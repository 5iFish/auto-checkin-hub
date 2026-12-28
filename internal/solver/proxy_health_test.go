package solver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// 绑定代理的账号在浏览器打开失败时，只要代理本身仍可达，就不得累计代理失败计数。
func reachableProxyURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return "http://" + listener.Addr().String()
}

func TestBrowserOpenFailureDoesNotMarkReachableProxyUnhealthy(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: reachableProxyURL(t), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "bound", SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return nil, errors.New("profile is locked by another host") }}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "browser_action"), nil)
	for i := 0; i < 5; i++ {
		if _, err := s.Solve(ctx, provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"}); err == nil {
			t.Fatal("open failure must surface an error")
		}
	}
	proxy, err := store.GetProxy(ctx, proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.FailureCount != 0 || !proxy.Healthy {
		t.Fatalf("reachable proxy must stay healthy: failure_count=%d healthy=%v", proxy.FailureCount, proxy.Healthy)
	}
}

// 真正的代理连通性故障（探测确认代理不可达）才计入失败。
func TestUnreachableProxyIsCountedAsProxyFailure(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "dead", URL: "http://127.0.0.1:9", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "dead", SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return nil, errors.New("launch failed") }}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "browser_action"), nil)
	if _, err := s.Solve(ctx, provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"}); err == nil {
		t.Fatal("expected failure")
	}
	proxy, err := store.GetProxy(ctx, proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.FailureCount != 1 {
		t.Fatalf("unreachable proxy must be counted once, got %d", proxy.FailureCount)
	}
}

// 导航失败（页面层面）不得计入代理失败。
func TestNavigateFailureDoesNotMarkProxyUnhealthy(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: reachableProxyURL(t), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "bound", SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	session := &brokenSession{fakeSession: &fakeSession{}, fail: "navigate"}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "browser_action"), nil)
	if _, err := s.Solve(ctx, provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"}); err == nil {
		t.Fatal("navigate failure must surface an error")
	}
	proxy, err := store.GetProxy(ctx, proxyID)
	if err != nil || proxy.FailureCount != 0 || !proxy.Healthy {
		t.Fatalf("navigation failure must not affect proxy health: %+v err=%v", proxy, err)
	}
}

// 挑战响应（待人工验证）不得计入代理失败。
func TestChallengeResponseDoesNotMarkProxyUnhealthy(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: reachableProxyURL(t), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "bound", SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, PageObserved: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "waf"), nil)
	if _, err := s.Solve(ctx, provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/"}); !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("expected manual verification, got %v", err)
	}
	proxy, err := store.GetProxy(ctx, proxyID)
	if err != nil || proxy.FailureCount != 0 || !proxy.Healthy {
		t.Fatalf("challenge response must not affect proxy health: %+v err=%v", proxy, err)
	}
}

// 未显式授权时 WAF/Turnstile 仍然 fail-closed，不调用视觉模型。
func TestSecurityChallengeStaysFailClosedWithoutOptIn(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, Challenge: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("vision must not be used without explicit opt-in")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	s := makeSolver(t, factory, vision, store, baseAccess(id, "waf"), nil)
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) || vision.calls != 0 || len(session.actions) != 0 {
		t.Fatalf("unauthorized account must stay fail-closed: err=%v vision=%d actions=%d", err, vision.calls, len(session.actions))
	}
}

// 显式授权后，视觉模型完成交互、页面恢复可见时回传站点 Cookie 与一次性 Token，且不声明签到成功。
func TestOptedInChallengeUsesVisionAndReturnsSession(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, Challenge: true}}
	cleared := false
	session.observe = func(f *fakeSession) browser.State {
		if cleared {
			return browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, PageObserved: true, Token: "one-time-token"}
		}
		return f.state
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		cleared = true
		return llm.Decision{Action: llm.ActionClick, X: 100, Y: 100}, "deepseek", nil
	}}
	access := baseAccess(id, "waf")
	access.AutoVerify = true
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 3 })
	result, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/"})
	if err != nil {
		t.Fatalf("opted-in challenge should complete: %v", err)
	}
	if vision.calls == 0 || len(session.actions) == 0 {
		t.Fatalf("vision must drive the challenge: calls=%d actions=%d", vision.calls, len(session.actions))
	}
	if result.Solution.Token != "one-time-token" || result.Solution.ActionCompleted || result.Solution.ActionOutcome != "" {
		t.Fatalf("challenge result must carry the token without claiming check-in success: %+v", result.Solution)
	}
	if len(result.Solution.Cookies) == 0 {
		t.Fatal("site cookies must be returned for the provider retry")
	}
}

// 显式授权但视觉模型无法解除挑战时，仍然转人工，不得伪造通过。
func TestOptedInChallengeFallsBackToManualWhenUnresolved(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, Challenge: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionWait, WaitMS: 10}, "deepseek", nil
	}}
	access := baseAccess(id, "turnstile")
	access.AutoVerify = true
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 2 })
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeTurnstile, URL: "https://site.test/"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("unresolved challenge must fall back to manual verification, got %v", err)
	}
}

// 登录页同时存在交互挑战与登录框时，授权账号必须先让视觉模型处理挑战，
// 不得在挑战未解除时提交本地登录（否则会白白消耗登录次数上限）。
func TestOptedInLoginDefersLocalLoginUntilChallengeCleared(t *testing.T) {
	store, id := testStore(t)
	// phase 0: 登录页同时有挑战与登录框；phase 1: 视觉模型解除挑战，只剩登录框；
	// phase 2: 本地登录提交后的业务页面（browser_action 目标此后仍可继续调用视觉模型）。
	phase := 0
	events := []string{}
	session := &fakeSession{state: browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK}}
	session.observe = func(f *fakeSession) browser.State {
		switch phase {
		case 0:
			return browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, Challenge: true, LoginRequired: true}
		case 1:
			return browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, LoginRequired: true}
		default:
			return browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: http.StatusOK, PageObserved: true}
		}
	}
	session.execute = func(f *fakeSession, d llm.Decision) error {
		if phase == 0 {
			phase = 1
		}
		events = append(events, "vlm")
		return nil
	}
	session.fill = func(f *fakeSession, in browser.LoginInput) {
		if phase == 0 {
			t.Error("挑战仍在时不得提交本地登录")
		}
		phase = 2
		events = append(events, "fill")
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClick, X: 10, Y: 10}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	access.AutoVerify = true
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 4 })
	// 本用例只验证先后顺序：挑战先交给视觉模型，解除后才提交本地登录。
	// 假会话没有签到业务证据，最终结果可能失败，这里不关心。
	_, _ = s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/console"})
	if vision.calls == 0 || len(session.actions) == 0 {
		t.Fatalf("挑战必须先交给视觉模型: calls=%d actions=%d", vision.calls, len(session.actions))
	}
	if len(session.fills) != 1 {
		t.Fatalf("本地登录只应提交一次，实际 %d 次", len(session.fills))
	}
	if len(events) == 0 || events[0] != "vlm" {
		t.Fatalf("挑战必须先由视觉模型处理，再提交本地登录: %v", events)
	}
}

// 视觉模型解除挑战之前不得提交任何本地登录。
func TestOptedInLoginNeverSubmitsWhileChallengeActive(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, Challenge: true, LoginRequired: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionWait, WaitMS: 10}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	access.AutoVerify = true
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 3 })
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/console"}); err == nil {
		t.Fatal("挑战未解除时不得成功返回")
	}
	if len(session.fills) != 0 {
		t.Fatalf("挑战仍在时不得提交本地登录，实际 %d 次", len(session.fills))
	}
}

// 未授权账号在登录页遇到挑战时保持 fail-closed，既不调用视觉模型也不提交登录。
func TestUnoptedInLoginWithChallengeStaysFailClosed(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, Challenge: true, LoginRequired: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("未授权账号不得调用视觉模型")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 3 })
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/console"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("未授权账号必须转人工，实际 %v", err)
	}
	if vision.calls != 0 || len(session.fills) != 0 || len(session.actions) != 0 {
		t.Fatalf("未授权账号不得交互: vision=%d fills=%d actions=%d", vision.calls, len(session.fills), len(session.actions))
	}
}

// 提交控件被站点锁定（disabled）时，授权账号必须先让视觉模型完成挑战，不得提交本地登录。
func TestOptedInLoginDefersWhenSubmitLocked(t *testing.T) {
	store, id := testStore(t)
	phase := 0
	session := &fakeSession{state: browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK}}
	session.observe = func(f *fakeSession) browser.State {
		switch phase {
		case 0:
			// 挑战组件尚未渲染出响应框，但提交按钮已被锁定。
			return browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, LoginRequired: true, SubmitLocked: true}
		default:
			return browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, LoginRequired: true}
		}
	}
	session.execute = func(f *fakeSession, d llm.Decision) error {
		if phase == 0 {
			phase = 1
		}
		return nil
	}
	session.fill = func(f *fakeSession, in browser.LoginInput) {
		if phase == 0 {
			t.Error("提交按钮被锁定时不得提交本地登录")
		}
		phase = 2
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClick, X: 10, Y: 10}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	access.AutoVerify = true
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 3 })
	_, _ = s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/console"})
	if vision.calls == 0 {
		t.Fatal("提交被锁定时必须先交给视觉模型")
	}
	if len(session.fills) == 0 {
		t.Fatal("挑战解除后应提交本地登录")
	}
}

// 未授权账号在提交控件被锁定时保持原有行为：不调用视觉模型，仍按本地登录流程提交。
func TestUnoptedInLoginWithLockedSubmitKeepsLegacyBehaviour(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/login", Ready: true, DocumentStatus: http.StatusOK, LoginRequired: true, SubmitLocked: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("未授权账号不得调用视觉模型")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.MaxSteps = 3 })
	_, _ = s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/console"})
	if vision.calls != 0 || len(session.actions) != 0 {
		t.Fatalf("未授权账号不得调用视觉模型: vision=%d actions=%d", vision.calls, len(session.actions))
	}
	if len(session.fills) == 0 {
		t.Fatal("未授权账号保持原有本地登录流程")
	}
}

// 浏览器本地启动失败（proxy 可达）在多代理池下也不得在同一次 Solve 内连续重拉浏览器，并暴露 browser_open_failed 分类。
func TestBrowserOpenFailureStopsProxyLoopAndExposesCategory(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	if _, err := store.CreateProxy(ctx, storage.Proxy{Name: "p1", URL: reachableProxyURL(t), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateProxy(ctx, storage.Proxy{Name: "p2", URL: reachableProxyURL(t), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var openCalls int
	factory := &fakeFactory{make: func(int) (browser.Session, error) {
		openCalls++
		return nil, errors.New("启动浏览器超时")
	}}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "browser_action"), func(o *Options) { o.MaxProxyAttempts = 2 })
	_, err := s.Solve(ctx, provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"})
	if err == nil {
		t.Fatal("expected browser open failure")
	}
	if openCalls != 1 {
		t.Fatalf("expected browser_open_failed to stop after 1 browser open, got %d", openCalls)
	}
	var categorized interface{ ErrorCategory() string }
	if !errors.As(err, &categorized) || categorized.ErrorCategory() != "browser_open_failed" {
		t.Fatalf("expected ErrorCategory() == browser_open_failed, got err=%v", err)
	}
}

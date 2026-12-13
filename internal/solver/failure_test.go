package solver

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type brokenSession struct {
	*fakeSession
	fail  string
	count int
}

func (b *brokenSession) Observe(ctx context.Context, g browser.Goal) (browser.State, error) {
	b.count++
	if b.fail == "observe" && b.count <= 2 {
		return browser.State{}, errors.New("temporary")
	}
	return b.fakeSession.Observe(ctx, g)
}
func (b *brokenSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	if b.fail == "snapshot" {
		return browser.Snapshot{}, errors.New("snapshot")
	}
	return b.fakeSession.Snapshot(ctx)
}
func (b *brokenSession) SetCookies(ctx context.Context, c []browser.Cookie) error {
	if b.fail == "cookies" {
		return errors.New("cookies")
	}
	return nil
}
func (b *brokenSession) Navigate(ctx context.Context, u string) error {
	if b.fail == "navigate" {
		return errors.New("navigate")
	}
	return b.fakeSession.Navigate(ctx, u)
}

type fixedVision struct {
	decision llm.Decision
	err      error
}

func (v fixedVision) Decide(context.Context, llm.DecisionRequest) (llm.Decision, string, error) {
	return v.decision, "fixed", v.err
}

func TestRetryTransientStepAndTerminalPaths(t *testing.T) {
	for _, mode := range []string{"observe", "snapshot", "cookies", "navigate", "invalid", "failed", "model", "missing", "execute"} {
		t.Run(mode, func(t *testing.T) {
			b := &brokenSession{fakeSession: &fakeSession{}, fail: mode}
			if mode == "execute" {
				b.execute = func(*fakeSession, llm.Decision) error { return errors.New("temporary") }
			}
			factory := &fakeFactory{make: func(int) (browser.Session, error) { return b, nil }}
			var vision Vision = fixedVision{decision: llm.Decision{Action: llm.ActionClickMark, MarkID: 1}}
			switch mode {
			case "invalid":
				vision = fixedVision{decision: llm.Decision{Action: llm.ActionClickMark, MarkID: 99}}
			case "failed":
				vision = fixedVision{decision: llm.Decision{Action: llm.ActionFailed}}
			case "model":
				vision = fixedVision{err: errors.New("unavailable")}
			case "missing":
				vision = nil
			}
			s := makeSolver(t, factory, vision, nil, baseAccess(0, "turnstile"), nil)
			_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"})
			if mode == "observe" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("故障未返回错误")
			}
			if !b.closed {
				t.Fatal("会话未关闭")
			}
		})
	}
}

func TestConfigurationExpiryPersistenceAndAuditFailures(t *testing.T) {
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return &fakeSession{state: browser.State{Completed: true}}, nil }}
	for _, options := range []Options{{Browser: factory, MaxSteps: 31}, {Browser: factory, PassiveChecks: -1}, {Browser: factory, MaxProxyAttempts: 6}} {
		if _, err := New(options); err == nil {
			t.Fatal("非法配置")
		}
	}
	if _, err := defaultAccess(context.Background(), provider.ChallengeRequest{URL: "file:///x"}); err == nil {
		t.Fatal("非法默认来源")
	}
	s, err := New(Options{Browser: factory, PassiveChecks: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeWAF}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", ExpiresAt: time.Now().Add(-time.Hour)}); err == nil {
		t.Fatal("过期请求")
	}
	a := baseAccess(0, "waf")
	s = makeSolver(t, factory, nil, nil, a, func(o *Options) {
		o.Persist = func(context.Context, Access, Result) error { return errors.New("disk") }
	})
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"}); err == nil {
		t.Fatal("持久化错误未上报")
	}
	store, _ := testStore(t)
	a.AccountID = 99999
	s = makeSolver(t, factory, nil, store, a, nil)
	_, err = s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"})
	var audit *auditError
	if !errors.As(err, &audit) {
		t.Fatalf("审计失败类型 %v", err)
	}
}

func TestLoginSafetyAndNoProxyBypass(t *testing.T) {
	ctx := context.Background()
	session := &fakeSession{state: browser.State{URL: "https://identity.test", TOTPRequired: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	access := baseAccess(0, "turnstile")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://identity.test"}}}
	s := makeSolver(t, factory, nil, nil, access, nil)
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{}); err == nil {
		t.Fatal("未配置 TOTP")
	}
	access.Logins[0].TOTPSecret = "invalid!"
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{}); err == nil {
		t.Fatal("非法 TOTP")
	}
	session.state.TOTPRequired = false
	session.state.LoginRequired = true
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{"https://identity.test:false": 2}); err == nil {
		t.Fatal("登录预算失效")
	}
	store, id := testStore(t)
	_, err := store.CreateProxy(ctx, storage.Proxy{Name: "broken", URL: "http://127.0.0.1:9001", AccountID: id, Enabled: true, FailureCount: 3, Healthy: false})
	if err != nil {
		t.Fatal(err)
	}
	s = makeSolver(t, factory, nil, store, baseAccess(id, "waf"), nil)
	if _, err := s.proxyCandidates(ctx, id); err == nil {
		t.Fatal("不健康代理被静默绕过")
	}
}

func TestStoreGatewayAndBrowserAction(t *testing.T) {
	store, id := testStore(t)
	client := visionServer(t, func(w http.ResponseWriter, r *http.Request) { answer(w, `{"action":"click_mark","mark_id":1}`) })
	if _, err := VisionFromStore(context.Background(), nil, llm.Options{}); err == nil {
		t.Fatal("nil store")
	}
	if _, err := VisionFromStore(context.Background(), store, llm.Options{}); err == nil {
		t.Fatal("无模型")
	}
	_, err := store.CreateLLMProvider(context.Background(), storage.LLMProvider{Name: "configured", ProviderType: "openai-compatible", Enabled: true, APIKey: "key", Config: map[string]any{"base_url": "http://127.0.0.1:1", "model": "mock"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VisionFromStore(context.Background(), store, llm.Options{}); err != nil {
		t.Fatal(err)
	}
	session := &fakeSession{}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	access := baseAccess(id, "browser_action")
	access.Goal.ResponseURL = "https://site.test/check"
	access.Goal.ResponseSuccessKey = "success"
	s := makeSolver(t, factory, client, store, access, func(o *Options) { o.MaxSteps = 1 })
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"}); err != nil {
		t.Fatal(err)
	}
}

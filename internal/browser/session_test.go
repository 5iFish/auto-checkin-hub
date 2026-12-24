package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod/lib/launcher"
)

func TestRodLocalLoginOAuthAndActionGuards(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	var site *httptest.Server
	site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/login":
			fmt.Fprint(w, `<form action="/otp" method="post"><input name="username" autocomplete="username"><input name="password" type="password"><button type="submit">登录</button></form>`)
		case "/otp":
			r.ParseForm()
			if r.Form.Get("password") != "local-pass" || r.Form.Get("username") != "local-user" {
				t.Error("本地登录未填写凭据")
			}
			fmt.Fprint(w, `<form action="/finish" method="post"><input name="otp" autocomplete="one-time-code"><button type="submit">Continue</button></form>`)
		case "/finish":
			r.ParseForm()
			if r.Form.Get("otp") != "287082" {
				t.Error("OTP 未填写")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated", Path: "/"})
			http.Redirect(w, r, "/callback?state=expected&code=code123", http.StatusFound)
		case "/callback":
			t.Error("browser must leave OAuth code redemption to the provider")
		case "/search":
			fmt.Fprint(w, `<input name="search" id="search"><button>Continue</button>`)
		default:
			fmt.Fprint(w, `<body>hello</body>`)
		}
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true, PersistentAccountIDs: []int64{4}})
	defer manager.Close()
	options := OpenOptions{AccountID: 4, ProfileKey: "account:4", AllowedOrigins: []string{site.URL}}
	session, err := manager.Open(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := manager.Open(ctx, options); err == nil {
		t.Fatal("同 Profile 并发未隔离")
	}
	if err := session.SetCookies(ctx, []Cookie{{Name: "seed", Value: "persisted", Domain: "127.0.0.1", Path: "/", Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if err := session.Navigate(ctx, site.URL+"/login"); err != nil {
		t.Fatal(err)
	}
	goal := Goal{Kind: "oauth", CallbackURL: site.URL + "/callback", OAuthState: "expected"}
	state, err := session.Observe(ctx, goal)
	if err != nil || !state.LoginRequired {
		t.Fatalf("%+v %v", state, err)
	}
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionType, Text: "ordinary"}); err == nil {
		t.Fatal("非输入元素接受文本")
	}
	if _, err := session.FillLogin(ctx, LoginInput{Origin: "https://not-allowed.test", Password: "x"}); err == nil {
		t.Fatal("未授权来源接受凭据")
	}
	if changed, err := session.FillLogin(ctx, LoginInput{Origin: site.URL, Username: "local-user", Password: "local-pass"}); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	waitState(t, ctx, session, goal, func(s State) bool { return s.TOTPRequired })
	if changed, err := session.FillLogin(ctx, LoginInput{Origin: site.URL, OTP: "287082"}); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	state = waitState(t, ctx, session, goal, func(s State) bool { return s.Completed })
	if state.Code != "code123" {
		t.Fatal(state)
	}
	badGoal := goal
	badGoal.OAuthState = "incorrect"
	bad, err := session.Observe(ctx, badGoal)
	if err != nil || bad.Completed {
		t.Fatalf("错误 OAuth state 被接受 %+v %v", bad, err)
	}
	cookies, err := session.Cookies(ctx, []string{site.URL})
	if err != nil {
		t.Fatal(err)
	}
	foundSession := false
	for _, c := range cookies {
		if c.Name == "session" && c.Value == "rotated" {
			foundSession = true
		}
	}
	if !foundSession {
		t.Fatal("缺少轮换 Cookie")
	}
	if _, err := agentbrowser.ResolveBinary(""); err == nil {
		// The OAuth guard serves a synthetic response without interactive elements.
		if err := session.Navigate(ctx, site.URL+"/search"); err != nil {
			t.Fatal(err)
		}
		shot, err := session.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		searchRef := ""
		for _, ref := range shot.Refs {
			if ref.Role == "textbox" || ref.Role == "input" || ref.Role == "searchbox" {
				searchRef = ref.ID
				break
			}
		}
		if searchRef == "" {
			t.Fatalf("expected textbox ref in agent-browser snapshot: %+v", shot.Refs)
		}
		if err := session.Execute(ctx, llm.Decision{Action: llm.ActionFill, Ref: "@" + searchRef, Text: "search word"}); err != nil {
			t.Fatal(err)
		}
		if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClick, X: 500, Y: 500}); err != nil {
			t.Fatal(err)
		}
		if err := session.Execute(ctx, llm.Decision{Action: llm.ActionDrag, X: 500, Y: 500, X2: 550, Y2: 550}); err != nil {
			t.Fatal(err)
		}
		if err := session.Execute(ctx, llm.Decision{Action: llm.ActionWait, WaitMS: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := session.Navigate(ctx, "https://not-allowed.test"); err == nil {
		t.Fatal("允许未授权导航")
	}
	if _, err := session.Cookies(ctx, []string{"https://not-allowed.test"}); err == nil {
		t.Fatal("允许未授权 Cookie")
	}
	if err := session.SetCookies(ctx, []Cookie{{Name: "x", Value: "x", Domain: "not-allowed.test"}}); err == nil {
		t.Fatal("允许跨域 Cookie 注入")
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	// 本地持久化 Profile 能保留带有效期的 Cookie，关闭不会删除目录。
	reopened, err := manager.Open(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	cs, err := reopened.Cookies(ctx, []string{site.URL})
	if err != nil {
		t.Fatal(err)
	}
	present := false
	for _, c := range cs {
		if c.Name == "seed" {
			present = true
		}
	}
	if !present {
		t.Fatal("Profile 未保留 Cookie")
	}
}

func waitState(t *testing.T, ctx context.Context, s Session, g Goal, predicate func(State) bool) State {
	t.Helper()
	for i := 0; i < 100; i++ {
		state, err := s.Observe(ctx, g)
		if err == nil && predicate(state) {
			return state
		}
		if err := Sleep(ctx, 20*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("本地页面状态未到达")
	return State{}
}

func TestRodRemoteContextIsolation(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l := launcher.New().Bin(bin).UserDataDir(t.TempDir()).Headless(true).Leakless(false)
	endpoint, err := l.Launch()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Kill()
	manager := NewManager(Config{DataDir: t.TempDir(), CDPURL: endpoint})
	a, err := manager.Open(ctx, OpenOptions{ProfileKey: "a", AllowedOrigins: []string{"http://127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := manager.Open(ctx, OpenOptions{ProfileKey: "b", AllowedOrigins: []string{"http://127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.SetCookies(ctx, []Cookie{{Name: "only-a", Value: "secret", Domain: "127.0.0.1", Path: "/"}}); err != nil {
		t.Fatal(err)
	}
	// 共享远程 CDP 模式下涉及 agent-browser 必须 fail-closed，严禁靠 tab 序号猜测页面防止跨账号串号。
	if _, err := a.Snapshot(ctx); !errors.Is(err, agentbrowser.ErrSharedCDPUnsupported) {
		t.Fatalf("shared remote CDP Snapshot must fail closed with ErrSharedCDPUnsupported, got %v", err)
	}
	if err := a.Execute(ctx, llm.Decision{Action: llm.ActionClick, X: 10, Y: 10}); !errors.Is(err, agentbrowser.ErrSharedCDPUnsupported) {
		t.Fatalf("shared remote CDP Execute must fail closed with ErrSharedCDPUnsupported, got %v", err)
	}
	cs, err := b.Cookies(ctx, []string{"http://127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if strings.HasPrefix(c.Name, "only-a") {
			t.Fatal("远程会话共享 Cookie")
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Cookies(ctx, []string{"http://127.0.0.1"}); err != nil {
		t.Fatalf("关闭一个远程会话关闭了整个浏览器 %v", err)
	}
}

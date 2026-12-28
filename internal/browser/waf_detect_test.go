package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

// 阿里云 WAF 拦截页的真实结构（脱敏）：head 里带 aliyun_waf_* meta，
// 正文是验证码容器与脚本变量，没有 iframe，也没有可读的中文提示。
const aliyunWAFPage = `<!doctype html><html><head><meta charset="UTF-8">
<meta name="aliyun_waf_aa" content="0000"><meta name="aliyun_waf_bb" content="1111">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Verification</title></head>
<body><div id="captcha-element" class="nc-container"></div><div id="capture-container"></div>
<div id="_umfp" style="display:none"></div><div id="tips_title"></div><div id="tips_message"></div>
<button id="button" class="login-btn" style="display: none;"></button>
<script src="/aliyunCaptcha.js"></script>
<script>var AC_Opt = {appkey: "CF_APP_WAF"}; var requestInfo = {"region":"sgp","type":"GET"};</script>
</body></html>`

// 拦截页必须被识别为交互挑战，而不是"页面可见"或"挑战已解除"。
func TestAliyunWAFInterstitialIsDetectedAsChallenge(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/aliyunCaptcha.js" {
			fmt.Fprint(w, `window.__captcha = {};`)
			return
		}
		fmt.Fprint(w, aliyunWAFPage)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "waf-detect", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "waf"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"waf", "browser_action"} {
		state, err := session.Observe(ctx, Goal{Kind: kind})
		if err != nil {
			t.Fatalf("observe(%s): %v", kind, err)
		}
		if !state.Challenge {
			t.Fatalf("goal=%s: 阿里云 WAF 拦截页必须被判定为挑战: %+v", kind, state)
		}
		if state.PageObserved || state.Completed {
			t.Fatalf("goal=%s: 拦截页不得被当作可见页面或已完成: %+v", kind, state)
		}
	}
}

// 普通业务页面不得被新增的挑战标记误伤。
func TestOrdinaryPageIsNotFlaggedAsChallenge(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>控制台</title></head><body><h1>今日用量</h1><button id="checkin">立即签到</button></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "waf-detect-clean", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if state.Challenge || !state.PageObserved {
		t.Fatalf("普通页面不得被判定为挑战: %+v", state)
	}
}

// TestCapturedWAFPageIsDetected 用现场抓取的拦截页样本（ACH_WAF_FIXTURE 指向的本地 HTML 文件）
// 验证真实结构能被识别为挑战；未提供样本时跳过，不依赖任何外部站点。
func TestCapturedWAFPageIsDetected(t *testing.T) {
	fixture := os.Getenv("ACH_WAF_FIXTURE")
	if fixture == "" {
		t.Skip("未提供 ACH_WAF_FIXTURE 样本")
	}
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "waf-fixture", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "waf"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"waf", "browser_action"} {
		state, err := session.Observe(ctx, Goal{Kind: kind})
		if err != nil {
			t.Fatalf("observe(%s): %v", kind, err)
		}
		if !state.Challenge {
			t.Fatalf("goal=%s: 现场样本必须被判定为挑战: %+v", kind, state)
		}
		if state.PageObserved || state.Completed {
			t.Fatalf("goal=%s: 现场样本不得被当作可见页面或已完成: %+v", kind, state)
		}
	}
}

// 标准 Turnstile 的响应框是 type=hidden 的零尺寸 input，按可见性判断会漏掉。
// 只要它存在且尚未写入一次性 Token，页面就必须被判定为挑战（登录按钮此时是 disabled）。
const turnstileLoginPage = `<!doctype html><html><head><title>Login</title>
<script src="/turnstile.js" async defer></script></head>
<body><form><input id="email" autocomplete="username"><input id="password" type="password" autocomplete="current-password">
<input type="hidden" name="cf-turnstile-response" id="cf-chl-widget-test_response">
<button type="submit" disabled>登录</button></form></body></html>`

func TestHiddenTurnstileResponseIsDetectedAsChallenge(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/turnstile.js" {
			fmt.Fprint(w, `window.__turnstile = {};`)
			return
		}
		fmt.Fprint(w, turnstileLoginPage)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "turnstile-hidden", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if !state.Challenge {
		t.Fatalf("隐藏的 Turnstile 响应框必须被判定为挑战: %+v", state)
	}
	if !state.LoginRequired {
		t.Fatalf("登录框仍应被识别，便于挑战解除后提交本地登录: %+v", state)
	}
	if state.PageObserved || state.Completed {
		t.Fatalf("挑战未解除的页面不得被当作可见页面或已完成: %+v", state)
	}
}

func TestTurnstileChallengePhaseUsesVisibleDOMText(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		message := "正在验证… 卡住? 故障排除"
		if r.URL.Path == "/failed" {
			message = "验证失败 故障排除"
		}
		fmt.Fprintf(w, `<!doctype html><html><body><div class="cf-turnstile"><div class="challenge-spinner"></div></div><p>%s</p></body></html>`, message)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "turnstile-phase", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "turnstile"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, test := range []struct {
		path string
		want string
	}{{path: "/verifying", want: "verifying"}, {path: "/failed", want: "failed"}} {
		if err := session.Navigate(ctx, site.URL+test.path); err != nil {
			t.Fatal(err)
		}
		state, err := session.Observe(ctx, Goal{Kind: "turnstile"})
		if err != nil {
			t.Fatalf("observe %s: %v", test.path, err)
		}
		if !state.Challenge || state.ChallengePhase != test.want {
			t.Errorf("body text for %s: Challenge=%v phase=%q, want Challenge=true phase=%q", test.path, state.Challenge, state.ChallengePhase, test.want)
		}
	}
}

// Turnstile 已写入一次性 Token 后不得继续判定为挑战，否则会一直等人工。
func TestFilledTurnstileResponseIsNotChallenge(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/turnstile.js" {
			fmt.Fprint(w, `window.__turnstile = {};`)
			return
		}
		page := strings.Replace(turnstileLoginPage, `id="cf-chl-widget-test_response">`, `id="cf-chl-widget-test_response" value="filled-token">`, 1)
		page = strings.Replace(page, `<button type="submit" disabled>`, `<button type="submit">`, 1)
		fmt.Fprint(w, page)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "turnstile-filled", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if state.Challenge {
		t.Fatalf("已写入 Token 的 Turnstile 不得继续判定为挑战: %+v", state)
	}
	if !state.LoginRequired {
		t.Fatalf("登录框应被识别: %+v", state)
	}
}

// 现场登录页（Turnstile 未完成）的行为：
//   - 组件已渲染但尚未写出响应框时也必须判为挑战（否则会过早提交本地登录）；
//   - 提交按钮 disabled 时必须报告 SubmitLocked。
func TestMountingTurnstileWidgetIsChallengeAndReportsSubmitLocked(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>Login</title></head>
<body><form><input id="email" autocomplete="username"><input id="password" type="password" autocomplete="current-password">
<button type="submit" disabled>登录</button></form>
<script>
const d=document.createElement('div');d.id='cf-chl-widget-mounting';d.style.cssText='width:300px;height:65px';
document.querySelector('form').appendChild(d);
</script></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "turnstile-mounting", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if !state.Challenge {
		t.Fatalf("挂载中的 Turnstile 组件必须判为挑战: %+v", state)
	}
	if !state.LoginRequired || !state.SubmitLocked {
		t.Fatalf("登录框与被锁定的提交按钮都必须被识别: %+v", state)
	}
}

// Turnstile 写入一次性 Token 后：不再判为挑战，提交按钮也不再被锁定。
func TestSolvedTurnstileIsNotChallengeAndUnlocksSubmit(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>Login</title></head>
<body><form><input id="email" autocomplete="username"><input id="password" type="password" autocomplete="current-password">
<button type="submit" disabled>登录</button></form>
<script>
const i=document.createElement('input');i.type='hidden';i.name='cf-turnstile-response';i.value='solved-token';
document.querySelector('form').appendChild(i);
const b=document.querySelector('button[type=submit]');if(b)b.disabled=false;
</script></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "turnstile-solved", AllowedOrigins: []string{site.URL}, Goal: Goal{Kind: "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if state.Challenge || state.SubmitLocked {
		t.Fatalf("已完成的 Turnstile 不得继续判为挑战或锁定提交: %+v", state)
	}
	if !state.LoginRequired {
		t.Fatalf("登录框应被识别: %+v", state)
	}
}

func TestGitHubTwoFactorDetectionAndAutoFill(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	var submittedOTP string
	var wrongFormSubmitted bool
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/sessions/two-factor/app":
			fmt.Fprint(w, `<!doctype html><html><head><title>Two-factor authentication · GitHub</title></head>
<body>
<form action="/wrong-form" method="post"><button type="submit">Sign out</button></form>
<form action="/sessions/two-factor" method="post">
  <input type="text" name="app_otp" id="app_totp" autocomplete="off" inputmode="numeric" placeholder="XXXXXX">
  <button type="submit">Verify</button>
</form>
</body></html>`)
		case "/wrong-form":
			wrongFormSubmitted = true
			fmt.Fprint(w, `<!doctype html><html><body>wrong</body></html>`)
		case "/sessions/two-factor":
			_ = r.ParseForm()
			submittedOTP = r.Form.Get("app_otp")
			http.Redirect(w, r, "/authorized", http.StatusFound)
		case "/authorized":
			fmt.Fprint(w, `<!doctype html><html><head><title>Authorized</title></head><body><div id="ok">Verified</div></body></html>`)
		case "/sessions/two-factor/webauthn":
			fmt.Fprint(w, `<!doctype html><html><head><title>Two-factor authentication · GitHub</title></head>
<body><h1>Two-factor authentication</h1><button type="button">Use passkey</button></body></html>`)
		case "/redeem":
			fmt.Fprint(w, `<!doctype html><html><head><title>Redeem</title></head>
<body><input id="rootpath" name="rootpath"><input id="redeem_code" name="redeem_code"></body></html>`)
		default:
			fmt.Fprint(w, `<!doctype html><html><body>ok</body></html>`)
		}
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	defer manager.Close()
	session, err := manager.Open(ctx, OpenOptions{
		ProfileKey:     "github-2fa-detect",
		AllowedOrigins: []string{site.URL},
		Goal:           Goal{Kind: "oauth"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// 1) Ordinary inputs containing "otp" as a substring ("rootpath") or "redeem_code" must NOT trigger TOTPRequired.
	if err := session.Navigate(ctx, site.URL+"/redeem"); err != nil {
		t.Fatal(err)
	}
	redeemState, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if redeemState.TOTPRequired || redeemState.LoginRequired {
		t.Fatalf("ordinary inputs falsely flagged as TOTP/Login: %+v", redeemState)
	}

	// 2) GitHub passkey / non-input 2FA route must still set TOTPRequired=true and FillLogin returns changed=false.
	if err := session.Navigate(ctx, site.URL+"/sessions/two-factor/webauthn"); err != nil {
		t.Fatal(err)
	}
	webauthnState, err := session.Observe(ctx, Goal{Kind: "oauth"})
	if err != nil {
		t.Fatal(err)
	}
	if !webauthnState.TOTPRequired || webauthnState.LoginRequired {
		t.Fatalf("passkey 2FA page must report TOTPRequired=true LoginRequired=false: %+v", webauthnState)
	}
	if changed, err := session.FillLogin(ctx, LoginInput{Origin: site.URL, OTP: "287082"}); err != nil || changed {
		t.Fatalf("passkey page without OTP input should return changed=false, got changed=%v err=%v", changed, err)
	}

	// 3) GitHub /sessions/two-factor/app with name=app_otp id=app_totp autocomplete=off is detected and submitted on the right form.
	if err := session.Navigate(ctx, site.URL+"/sessions/two-factor/app"); err != nil {
		t.Fatal(err)
	}
	app2FAState, err := session.Observe(ctx, Goal{Kind: "oauth"})
	if err != nil {
		t.Fatal(err)
	}
	if !app2FAState.TOTPRequired || app2FAState.LoginRequired {
		t.Fatalf("GitHub /sessions/two-factor/app must report TOTPRequired=true LoginRequired=false: %+v", app2FAState)
	}
	changed, err := session.FillLogin(ctx, LoginInput{Origin: site.URL, OTP: "287082"})
	if err != nil || !changed {
		t.Fatalf("FillLogin failed on app_otp/#app_totp: changed=%v err=%v", changed, err)
	}
	waitState(t, ctx, session, Goal{Kind: "oauth", SuccessSelector: "#ok"}, func(s State) bool { return !s.TOTPRequired && s.Ready })
	if wrongFormSubmitted {
		t.Fatal("FillLogin clicked an unrelated submit button outside the 2FA form")
	}
	if submittedOTP != "287082" {
		t.Fatalf("expected submitted app_otp=287082, got %q", submittedOTP)
	}
}

package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod/lib/launcher"
)

func TestProfileIsolationAndOriginPolicy(t *testing.T) {
	dir := t.TempDir()
	a, err := ProfilePath(dir, "../../alice")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ProfilePath(dir, "bob")
	if a == b || filepath.Dir(a) != filepath.Join(dir, "profiles") || strings.Contains(a, "alice") {
		t.Fatalf("不安全的目录 %s", a)
	}
	if _, err := ProfilePath(dir, ""); err == nil {
		t.Fatal("空身份")
	}
	for _, raw := range []string{"https://allowed.test.evil/", "http://allowed.test/", "file:///x", "https://dummy:dummy@allowed.test"} {
		if AllowedURL(raw, []string{"https://allowed.test"}) {
			t.Errorf("接受了 %s", raw)
		}
	}
	if !AllowedURL("https://allowed.test/path?x=1", []string{"https://allowed.test"}) {
		t.Fatal("来源匹配失败")
	}
}

func TestParseMarksAndBezier(t *testing.T) {
	marks, err := ParseMarks([]byte(`[{"id":1,"x":0,"y":0,"width":10,"height":20,"tag":"button"}]`))
	if err != nil || len(marks) != 1 {
		t.Fatalf("%v %v", marks, err)
	}
	for _, bad := range []string{`{}`, `[{"id":0}]`, `[{"id":1,"width":5,"height":5},{"id":1,"width":5,"height":5}]`} {
		if _, err := ParseMarks([]byte(bad)); err == nil {
			t.Errorf("接受 %s", bad)
		}
	}
	start, end := Point{0, 0}, Point{300, 200}
	path := BezierPath(start, end, 40, rand.New(rand.NewSource(3)))
	if path[0] != start || path[39] != end {
		t.Fatal("轨迹端点错误")
	}
	for i, p := range path {
		if math.IsNaN(p.X) || math.IsNaN(p.Y) {
			t.Fatal("NaN")
		}
		if i > 0 && math.Hypot(p.X-path[i-1].X, p.Y-path[i-1].Y) > 30 {
			t.Fatal("轨迹不连续")
		}
	}
	if len(BezierPath(start, start, 0, nil)) != 2 {
		t.Fatal("步数下限")
	}
}

func TestMaskScriptDefensiveSelectors(t *testing.T) {
	for _, required := range []string{"input,textarea", "contenteditable", "one-time-code", "shadowRoot", "IFRAME", "secrets.some", "background:#111", "pointer-events:none"} {
		if !strings.Contains(maskOverlayScript, required) {
			t.Errorf("遮罩缺少 %s", required)
		}
	}
	if strings.Contains(maskOverlayScript, "e.value") {
		t.Fatal("遮罩脚本读取了表单值")
	}
	if !strings.Contains(fillScript, "location.origin") {
		t.Fatal("本地凭据防线缺失")
	}
}

func TestMissingBrowserReturnsError(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: filepath.Join(t.TempDir(), "missing-browser")})
	_, err := manager.Open(context.Background(), OpenOptions{ProfileKey: "test", AllowedOrigins: []string{"http://localhost"}})
	if err != ErrUnavailable {
		t.Fatalf("%v", err)
	}
}

func TestMissingAgentBrowserFailsClosedWithoutRodFallback(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><button>立即签到</button></body></html>`)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := NewManager(Config{
		DataDir:         t.TempDir(),
		Binary:          bin,
		Stealth:         true,
		AgentBrowserBin: filepath.Join(t.TempDir(), "missing-agent-browser"),
	})
	session, err := m.Open(ctx, OpenOptions{ProfileKey: "missing-ab", AllowedOrigins: []string{site.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Snapshot(ctx); !errors.Is(err, agentbrowser.ErrUnavailable) {
		t.Fatalf("expected fail-closed agentbrowser.ErrUnavailable on Snapshot, got %v", err)
	}
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClick, X: 10, Y: 10}); !errors.Is(err, agentbrowser.ErrUnavailable) {
		t.Fatalf("expected fail-closed agentbrowser.ErrUnavailable on Execute, got %v", err)
	}
}

// 真实浏览器 + agent-browser 集成冒烟测试（验证隐私遮罩、click_ref 触发 Tier 1 网络证据及 Cloudflare Stealth 兼容性）。
func TestRodAgentBrowserLocalSmokeAndStealthCompatibility(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	if _, err := agentbrowser.ResolveBinary(""); err != nil {
		t.Skip("没有本机 agent-browser CLI")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/checkin" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"success":true,"data":{"quota_awarded":500}}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body>
			<input type="password" value="local-secret" style="position:absolute;left:50px;top:50px;width:200px;height:40px">
			<button id="btn" style="position:absolute;left:100px;top:150px" onclick="fetch('/api/user/checkin',{method:'POST'}).then(()=>{this.textContent='今日已签到';this.disabled=true;})">立即签到</button>
		</body></html>`)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	m := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	session, err := m.Open(ctx, OpenOptions{
		ProfileKey:      "smoke-ab",
		AllowedOrigins:  []string{site.URL},
		SensitiveValues: []string{"local-secret"},
		Goal:            Goal{Kind: "browser_action"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	// 无 ResponseURL，仅凭 checkin_page_path 自动分层验证！
	goal := Goal{Kind: "browser_action"}
	if _, err := session.Observe(ctx, goal); err != nil {
		t.Fatal(err)
	}
	shot, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if shot.Engine != agentbrowser.EngineName {
		t.Fatalf("expected engine %q, got %q", agentbrowser.EngineName, shot.Engine)
	}
	img, err := png.Decode(bytes.NewReader(shot.Image))
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(150, 70).RGBA()
	if r > 0x2000 || g > 0x2000 || b > 0x2000 {
		t.Fatal("密码区域没有被遮罩")
	}
	refID := ""
	for _, ref := range shot.Refs {
		if strings.Contains(ref.Name, "立即签到") {
			refID = ref.ID
			break
		}
	}
	if refID == "" {
		t.Fatalf("agent-browser snapshot -i 未找到签到按钮 ref: %+v", shot.Refs)
	}
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClickRef, Ref: "@" + refID}); err != nil {
		t.Fatal(err)
	}
	// 复用旧 @eN 必须被拒绝（未重新 snapshot）。
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClickRef, Ref: "@" + refID}); !errors.Is(err, agentbrowser.ErrStaleRef) {
		t.Fatalf("reusing stale ref must fail with ErrStaleRef, got %v", err)
	}
	// 验证 Tier 1 自动网络证据命中！
	completed := false
	for i := 0; i < 30; i++ {
		state, err := session.Observe(ctx, goal)
		if err != nil {
			t.Fatal(err)
		}
		if state.Completed && state.EvidenceLevel == "network" {
			completed = true
			break
		}
		if err := Sleep(ctx, 50*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	if !completed {
		t.Fatal("未观测到 Tier 1 自动签到成功网络响应")
	}
	// Cloudflare Stealth 兼容性核验：agent-browser 通过 --cdp 附着执行 snapshot/screenshot/click 后，
	// 严禁破坏 navigator.webdriver、非 HeadlessChrome UA 与视口尺寸。
	rs := session.(*rodSession)
	res, err := rs.page.Context(ctx).Eval(`() => ({webdriver: navigator.webdriver, ua: navigator.userAgent, width: innerWidth, height: innerHeight})`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Value.Get("webdriver").Bool() {
		t.Fatal("agent-browser CDP attach broke navigator.webdriver stealth (got true)")
	}
	if strings.Contains(res.Value.Get("ua").Str(), "HeadlessChrome") {
		t.Fatalf("agent-browser CDP attach leaked HeadlessChrome UA: %q", res.Value.Get("ua").Str())
	}
	if res.Value.Get("width").Int() != 1280 || res.Value.Get("height").Int() != 900 {
		t.Fatalf("agent-browser CDP attach altered viewport: %dx%d", res.Value.Get("width").Int(), res.Value.Get("height").Int())
	}
}

func TestSameOriginIframeScriptsPreserveSecurityBoundaries(t *testing.T) {
	for _, script := range []struct {
		name string
		src  string
	}{
		{"maskOverlayScript", maskOverlayScript},
		{"sameOriginFrameTextScript", sameOriginFrameTextScript},
		{"sameOriginFrameSelectorVisibleScript", sameOriginFrameSelectorVisibleScript},
	} {
		for _, required := range []string{"origin!==topOrigin", "allowed.includes(origin)", "http:", "https:", "IFRAME"} {
			if !strings.Contains(script.src, required) {
				t.Errorf("%s missing same-origin boundary guard %q", script.name, required)
			}
		}
		for _, forbidden := range []string{"e.value", "document.cookie", "localStorage"} {
			if strings.Contains(script.src, forbidden) {
				t.Errorf("%s must never read %q", script.name, forbidden)
			}
		}
	}
	if !strings.Contains(clearOverlayScript, "contentDocument") {
		t.Fatal("clearOverlayScript must recursively clear overlays inside accessible same-origin iframes")
	}
}

func TestSameOriginIframeMaskingAndLocalTextExtraction(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	crossOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body style="background:#fff"><div>本轮已签到 CROSS_ORIGIN_SECRET</div></body></html>`)
	}))
	defer crossOrigin.Close()

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/checkin/":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff;margin:0">
				<div id="status">本轮已签到</div>
				<input id="secret-input" type="password" value="hidden-pass" style="width:120px;height:30px">
				<span id="secret-text">tok_live_99887766</span>
				<button disabled>已领取，等待下次 12:00</button>
			</body></html>`)
		case "/login":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff"><div>登录页</div><input type="password"></body></html>`)
		default:
			fmt.Fprintf(w, `<!doctype html><html><body style="background:#fff;margin:0">
				<h1>每日签到</h1>
				<iframe id="same" src="/checkin/" width="400" height="200"></iframe>
				<iframe id="same-login" src="/login" width="200" height="100"></iframe>
				<iframe id="cross" src="%s/" width="200" height="100"></iframe>
				<iframe id="sandboxed" sandbox="allow-scripts" src="/checkin/" width="200" height="100"></iframe>
			</body></html>`, crossOrigin.URL)
		}
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	session, err := m.Open(ctx, OpenOptions{
		ProfileKey:      "same-origin-iframe-test",
		AllowedOrigins:  []string{site.URL},
		SensitiveValues: []string{"tok_live_99887766"},
		Goal:            Goal{Kind: "browser_action"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL+"/custom/daily-checkin"); err != nil {
		t.Fatal(err)
	}

	rs := session.(*rodSession)
	frameText := rs.collectSameOriginFrameTextLocked(ctx)
	if !strings.Contains(frameText, "本轮已签到") || !strings.Contains(frameText, "已领取，等待下次 12:00") {
		t.Fatalf("expected same-origin iframe text to be collected, got %q", frameText)
	}
	if strings.Contains(frameText, "CROSS_ORIGIN_SECRET") {
		t.Fatalf("cross-origin iframe text must never be collected: %q", frameText)
	}
	if !rs.sameOriginFrameSelectorVisibleLocked(ctx, "#status") {
		t.Fatal("expected selector inside same-origin iframe to be visible")
	}

	res, err := rs.page.Context(ctx).Eval(maskOverlayScript, []string{"tok_live_99887766"}, "", []string{site.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Value.Get("masks").Arr()) < 5 {
		t.Fatalf("expected masks for same-origin input + secret text + login/cross/sandboxed iframes, got %v", res.Value.Get("masks"))
	}
	stateRes, err := rs.page.Context(ctx).Eval(`() => {
		const same = document.getElementById('same');
		const sameOverlay = same && same.contentDocument && same.contentDocument.getElementById('__ach_overlay');
		const topOverlay = document.getElementById('__ach_overlay');
		return {
			topMasks: topOverlay ? topOverlay.children.length : 0,
			sameInnerMasks: sameOverlay ? sameOverlay.children.length : 0,
		};
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if stateRes.Value.Get("topMasks").Int() != 3 {
		t.Fatalf("expected exactly 3 top-level full iframe masks (login, cross-origin, sandboxed) while leaving non-sensitive same-origin checkin iframe unblocked, got %d", stateRes.Value.Get("topMasks").Int())
	}
	if stateRes.Value.Get("sameInnerMasks").Int() < 2 {
		t.Fatalf("expected inner masks inside same-origin iframe for password input and secret text, got %d", stateRes.Value.Get("sameInnerMasks").Int())
	}

	if _, err := rs.page.Context(ctx).Eval(clearOverlayScript); err != nil {
		t.Fatal(err)
	}
	clearedRes, err := rs.page.Context(ctx).Eval(`() => {
		const same = document.getElementById('same');
		return {
			top: !!document.getElementById('__ach_overlay'),
			inner: !!(same && same.contentDocument && same.contentDocument.getElementById('__ach_overlay')),
		};
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if clearedRes.Value.Get("top").Bool() || clearedRes.Value.Get("inner").Bool() {
		t.Fatalf("clearOverlayScript left overlay behind: %v", clearedRes.Value)
	}
}

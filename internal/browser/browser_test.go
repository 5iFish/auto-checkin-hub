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

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod/lib/launcher"
)

func TestProfileIsolationAndOriginPolicy(t *testing.T) {
	dir := t.TempDir()
	a, err := ProfilePath(dir, "../../alice")
	if err != nil {
		t.Fatal(err)
	}
	aAgain, err := ProfilePath(dir, "../../alice")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ProfilePath(dir, "bob")
	if a != aAgain || a == b || filepath.Dir(a) != filepath.Join(dir, "profiles") || strings.Contains(a, "alice") {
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

// 真实浏览器原生 go-rod CDP 集成冒烟测试（验证隐私遮罩、click_ref 触发 Tier 1 网络证据及 Cloudflare Stealth 兼容性）。
func TestRodNativeCDPLocalSmokeAndStealthCompatibility(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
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
	if shot.Engine != EngineName {
		t.Fatalf("expected engine %q, got %q", EngineName, shot.Engine)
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
		t.Fatalf("go-rod CDP snapshot 未找到签到按钮 ref: %+v", shot.Refs)
	}
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClickRef, Ref: "@" + refID}); err != nil {
		t.Fatal(err)
	}
	// 复用旧 @eN 必须被拒绝（未重新 snapshot）。
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClickRef, Ref: "@" + refID}); !errors.Is(err, ErrStaleRef) {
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
	// Chromium compatibility verification: agent-browser through --cdp must not
	// alter navigator.webdriver, the native UA, or the viewport dimensions.
	rs := testRodSession(session)
	res, err := rs.page.Context(ctx).Eval(`() => ({webdriver: navigator.webdriver, ua: navigator.userAgent, width: innerWidth, height: innerHeight})`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Value.Get("webdriver").Bool() {
		t.Fatal("agent-browser CDP attach broke navigator.webdriver stealth (got true)")
	}
	if !strings.Contains(res.Value.Get("ua").Str(), "Chrome/") {
		t.Fatalf("agent-browser CDP attach returned an unexpected native UA: %q", res.Value.Get("ua").Str())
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
		for _, required := range []string{
			"origin!==topOrigin",
			"!allowed.includes(origin)",
			"catch(_){return '';}",
			"hasAttribute('sandbox')",
			"hasAttribute('srcdoc')",
			"location.hash",
			"sso|2fa|mfa|totp|challenge",
			"toUpperCase()",
			"http:",
			"https:",
			"IFRAME",
		} {
			if !strings.Contains(script.src, required) {
				t.Errorf("%s missing same-origin boundary guard %q", script.name, required)
			}
		}
		for _, forbidden := range []string{"e.value", "document.cookie", "localStorage", "allowed.length>0"} {
			if strings.Contains(script.src, forbidden) {
				t.Errorf("%s must never contain %q", script.name, forbidden)
			}
		}
	}
	if !strings.Contains(maskOverlayScript, `[contenteditable]:not([contenteditable="false"])`) {
		t.Fatal("maskOverlayScript must match bare and non-false contenteditable elements")
	}
	if !strings.Contains(maskOverlayScript, `try{maskDoc(childDoc,depth+1,ox+r.left,oy+r.top);}catch(_){cover(r);}`) {
		t.Fatal("maskOverlayScript must fall back to cover(r) if recursive masking throws")
	}
	if !strings.Contains(clearOverlayScript, "contentDocument") {
		t.Fatal("clearOverlayScript must recursively clear overlays inside accessible same-origin iframes")
	}
	removeIdx := strings.Index(clearOverlayScript, "getElementById('__ach_overlay')")
	depthIdx := strings.Index(clearOverlayScript, "if(depth>=4)return;")
	if removeIdx < 0 || depthIdx < 0 || removeIdx > depthIdx {
		t.Fatal("clearOverlayScript must clear current doc overlay before checking depth>=4")
	}
}

func TestSameOriginIframeMaskingAndLocalTextExtraction(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	crossOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body style="background:#fff"><div id="cross-only">本轮已签到 CROSS_ORIGIN_SECRET</div></body></html>`)
	}))
	defer crossOrigin.Close()

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/checkin/":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff;margin:0">
				<div id="status">本轮已签到</div>
				<input id="secret-input" type="password" value="hidden-pass" style="width:120px;height:30px">
				<div id="bare-editable" contenteditable style="width:120px;height:20px">draft</div>
				<div id="readonly-editable" contenteditable="false" style="width:120px;height:20px">public</div>
				<span id="secret-text">tok_live_99887766</span>
				<button disabled>已领取，等待下次 12:00</button>
			</body></html>`)
		case "/checkin-sandbox-same-origin/":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff;margin:0">
				<div id="sandbox-same-origin-status">SANDBOX_SAME_ORIGIN_LEAK 本轮已签到</div>
			</body></html>`)
		case "/login":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff"><div id="login-only">LOGIN_PAGE_LEAK</div><input type="password"></body></html>`)
		case "/spa/":
			fmt.Fprint(w, `<!doctype html><html><body style="background:#fff"><div id="hash-auth-only">HASH_AUTH_LEAK 本轮已签到</div><input type="password"></body></html>`)
		case "/nest/1":
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0"><iframe id="n2" src="/nest/2" width="180" height="80"></iframe></body></html>`)
		case "/nest/2":
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0"><iframe id="n3" src="/nest/3" width="160" height="70"></iframe></body></html>`)
		case "/nest/3":
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0"><iframe id="n4" src="/nest/4" width="140" height="60"></iframe></body></html>`)
		case "/nest/4":
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0"><input id="deep-secret" type="password" style="width:80px;height:20px"></body></html>`)
		default:
			fmt.Fprintf(w, `<!doctype html><html><body style="background:#fff;margin:0">
				<h1>每日签到</h1>
				<iframe id="same" src="/checkin/" width="320" height="160"></iframe>
				<iframe id="same-login" src="/login" width="150" height="60"></iframe>
				<iframe id="same-hash-login" src="/spa/#/login" width="150" height="60"></iframe>
				<iframe id="same-hash-2fa" src="/spa/#/2fa" width="150" height="60"></iframe>
				<iframe id="cross" src="%s/" width="150" height="60"></iframe>
				<iframe id="sandboxed" sandbox="allow-scripts" src="/checkin/" width="150" height="60"></iframe>
				<iframe id="sandboxed-same-origin" sandbox="allow-same-origin" src="/checkin-sandbox-same-origin/" width="150" height="60"></iframe>
				<iframe id="srcdoc-frame" srcdoc="<div id='srcdoc-status'>SRCDOC_LEAK 本轮已签到</div>" width="150" height="60"></iframe>
				<iframe id="deep-nest" src="/nest/1" width="200" height="90"></iframe>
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

	rs := testRodSession(session)
	frameText := rs.collectSameOriginFrameTextLocked(ctx)
	if !strings.Contains(frameText, "本轮已签到") || !strings.Contains(frameText, "已领取，等待下次 12:00") {
		t.Fatalf("expected same-origin iframe text to be collected, got %q", frameText)
	}
	for _, forbidden := range []string{"CROSS_ORIGIN_SECRET", "SANDBOX_SAME_ORIGIN_LEAK", "SRCDOC_LEAK", "LOGIN_PAGE_LEAK", "HASH_AUTH_LEAK"} {
		if strings.Contains(frameText, forbidden) {
			t.Fatalf("restricted iframe text %q must never be collected: %q", forbidden, frameText)
		}
	}
	if !rs.sameOriginFrameSelectorVisibleLocked(ctx, "#status") {
		t.Fatal("expected selector inside same-origin iframe to be visible")
	}
	for _, blockedSel := range []string{"#cross-only", "#sandbox-same-origin-status", "#srcdoc-status", "#login-only", "#hash-auth-only"} {
		if rs.sameOriginFrameSelectorVisibleLocked(ctx, blockedSel) {
			t.Fatalf("selector %q inside restricted iframe must not be matched", blockedSel)
		}
	}

	// P1-2: empty or malformed allowedOrigins must fail closed across all three scripts.
	for _, badOrigins := range [][]string{{}, {"not-a-url"}} {
		emptyTextRes, err := rs.page.Context(ctx).Eval(sameOriginFrameTextScript, badOrigins)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(emptyTextRes.Value.Str()) != "" {
			t.Fatalf("empty/malformed allowedOrigins=%v must collect no iframe text, got %q", badOrigins, emptyTextRes.Value.Str())
		}
		emptySelRes, err := rs.page.Context(ctx).Eval(sameOriginFrameSelectorVisibleScript, "#status", badOrigins)
		if err != nil {
			t.Fatal(err)
		}
		if emptySelRes.Value.Bool() {
			t.Fatalf("empty/malformed allowedOrigins=%v must not match iframe selector", badOrigins)
		}
		if _, err := rs.page.Context(ctx).Eval(maskOverlayScript, []string{"tok_live_99887766"}, "", badOrigins); err != nil {
			t.Fatal(err)
		}
		failClosedState, err := rs.page.Context(ctx).Eval(`() => {
			const same = document.getElementById('same');
			const topOverlay = document.getElementById('__ach_overlay');
			return {
				topMasks: topOverlay ? topOverlay.children.length : 0,
				sameInner: !!(same && same.contentDocument && same.contentDocument.getElementById('__ach_overlay')),
			};
		}`)
		if err != nil {
			t.Fatal(err)
		}
		if failClosedState.Value.Get("topMasks").Int() != 9 || failClosedState.Value.Get("sameInner").Bool() {
			t.Fatalf("empty/malformed allowedOrigins=%v must fail-closed mask all 9 iframes at top level without entering #same, got %v", badOrigins, failClosedState.Value)
		}
		if _, err := rs.page.Context(ctx).Eval(clearOverlayScript); err != nil {
			t.Fatal(err)
		}
	}

	// Authorized origin: only #same and #deep-nest (depths 1..4) may be entered;
	// all 7 blocked iframes (login, #/login, #/2fa, cross, sandboxed, sandbox allow-same-origin, srcdoc)
	// must be top-level black-masked with no inner overlay.
	res, err := rs.page.Context(ctx).Eval(maskOverlayScript, []string{"tok_live_99887766"}, "", []string{site.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Value.Get("masks").Arr()) < 10 {
		t.Fatalf("expected masks for blocked iframes + same-origin inputs/contenteditable/secret + deep depth-4 input, got %v", res.Value.Get("masks"))
	}
	stateRes, err := rs.page.Context(ctx).Eval(`() => {
		const same = document.getElementById('same');
		const sboxSame = document.getElementById('sandboxed-same-origin');
		const srcdocFrame = document.getElementById('srcdoc-frame');
		const hashLogin = document.getElementById('same-hash-login');
		const hash2fa = document.getElementById('same-hash-2fa');
		const d1 = document.getElementById('deep-nest')?.contentDocument;
		const d2 = d1?.getElementById('n2')?.contentDocument;
		const d3 = d2?.getElementById('n3')?.contentDocument;
		const d4 = d3?.getElementById('n4')?.contentDocument;
		const sameOverlay = same && same.contentDocument && same.contentDocument.getElementById('__ach_overlay');
		const topOverlay = document.getElementById('__ach_overlay');
		const coversEl = (overlay, el) => {
			if (!overlay || !el) return false;
			const r = el.getBoundingClientRect();
			return Array.from(overlay.children).some((m) => {
				const mr = m.getBoundingClientRect();
				return mr.left <= r.left + 1 && mr.top <= r.top + 1 && mr.right >= r.right - 1 && mr.bottom >= r.bottom - 1;
			});
		};
		return {
			topMasks: topOverlay ? topOverlay.children.length : 0,
			sameInnerMasks: sameOverlay ? sameOverlay.children.length : 0,
			bareEditableMasked: coversEl(sameOverlay, same?.contentDocument?.getElementById('bare-editable')),
			readonlyEditableMasked: coversEl(sameOverlay, same?.contentDocument?.getElementById('readonly-editable')),
			sboxSameInner: !!(sboxSame && sboxSame.contentDocument && sboxSame.contentDocument.getElementById('__ach_overlay')),
			srcdocInner: !!(srcdocFrame && srcdocFrame.contentDocument && srcdocFrame.contentDocument.getElementById('__ach_overlay')),
			hashLoginInner: !!(hashLogin && hashLogin.contentDocument && hashLogin.contentDocument.getElementById('__ach_overlay')),
			hash2faInner: !!(hash2fa && hash2fa.contentDocument && hash2fa.contentDocument.getElementById('__ach_overlay')),
			depth4Masked: !!(d4 && d4.getElementById('__ach_overlay') && d4.getElementById('__ach_overlay').children.length >= 1),
		};
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if stateRes.Value.Get("topMasks").Int() != 7 {
		t.Fatalf("expected exactly 7 top-level full iframe masks (login, #/login, #/2fa, cross, sandbox, sandbox-same-origin, srcdoc), got %d", stateRes.Value.Get("topMasks").Int())
	}
	if stateRes.Value.Get("sameInnerMasks").Int() < 3 {
		t.Fatalf("expected inner masks inside #same for password input, bare contenteditable, and secret text, got %d", stateRes.Value.Get("sameInnerMasks").Int())
	}
	if !stateRes.Value.Get("bareEditableMasked").Bool() {
		t.Fatal("expected bare [contenteditable] element inside #same to be masked")
	}
	if stateRes.Value.Get("readonlyEditableMasked").Bool() {
		t.Fatal("contenteditable='false' element inside #same must NOT be masked")
	}
	for _, key := range []string{"sboxSameInner", "srcdocInner", "hashLoginInner", "hash2faInner"} {
		if stateRes.Value.Get(key).Bool() {
			t.Fatalf("restricted iframe %s must NOT be entered for inner masking", key)
		}
	}
	if !stateRes.Value.Get("depth4Masked").Bool() {
		t.Fatal("expected depth-4 same-origin iframe input to be masked")
	}

	if _, err := rs.page.Context(ctx).Eval(clearOverlayScript); err != nil {
		t.Fatal(err)
	}
	clearedRes, err := rs.page.Context(ctx).Eval(`() => {
		const same = document.getElementById('same');
		const d1 = document.getElementById('deep-nest')?.contentDocument;
		const d2 = d1?.getElementById('n2')?.contentDocument;
		const d3 = d2?.getElementById('n3')?.contentDocument;
		const d4 = d3?.getElementById('n4')?.contentDocument;
		return {
			top: !!document.getElementById('__ach_overlay'),
			inner: !!(same && same.contentDocument && same.contentDocument.getElementById('__ach_overlay')),
			d1: !!(d1 && d1.getElementById('__ach_overlay')),
			d2: !!(d2 && d2.getElementById('__ach_overlay')),
			d3: !!(d3 && d3.getElementById('__ach_overlay')),
			d4: !!(d4 && d4.getElementById('__ach_overlay')),
		};
	}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"top", "inner", "d1", "d2", "d3", "d4"} {
		if clearedRes.Value.Get(key).Bool() {
			t.Fatalf("clearOverlayScript left overlay behind at %s: %v", key, clearedRes.Value)
		}
	}
}

func TestMaskScriptExcludesNonSecretInputsAndNewScriptsPreserveSecurityBoundaries(t *testing.T) {
	if !strings.Contains(maskOverlayScript, "checkbox|radio|button|submit|reset") {
		t.Fatal("maskOverlayScript must exempt checkbox/radio/button/submit/reset inputs from generic redaction")
	}
	if !strings.Contains(maskOverlayScript, `e.matches('[data-sensitive],[autocomplete="one-time-code"]')`) {
		t.Fatal("maskOverlayScript must still mask checkbox/button inputs explicitly marked data-sensitive or one-time-code")
	}
	for _, script := range []struct {
		name string
		src  string
	}{
		{"sameOriginIframesLoadingScript", sameOriginIframesLoadingScript},
		{"sameOriginFrameButtonsScript", sameOriginFrameButtonsScript},
		{"scrollContainerScript", scrollContainerScript},
	} {
		for _, required := range []string{
			"origin!==topOrigin",
			"!allowed.includes(origin)",
			"catch(_){return '';}",
			"hasAttribute('sandbox')",
			"hasAttribute('srcdoc')",
			"location.hash",
			"sso|2fa|mfa|totp|challenge",
			"toUpperCase()",
			"http:",
			"https:",
			"IFRAME",
		} {
			if !strings.Contains(script.src, required) {
				t.Errorf("%s missing same-origin boundary guard %q", script.name, required)
			}
		}
		for _, forbidden := range []string{"e.value", "document.cookie", "localStorage", "allowed.length>0"} {
			if strings.Contains(script.src, forbidden) {
				t.Errorf("%s must never contain %q", script.name, forbidden)
			}
		}
	}
}

func TestBuildResidentStorageRestoreScript(t *testing.T) {
	script, ok := buildResidentStorageRestoreScript(
		"https://apikey.casa",
		[]residentStorageItem{
			{Key: "theme", Value: "dark"},
			{Key: "user_password", Value: "secret"},
			{Key: "totp_seed", Value: "123456"},
		},
		[]residentStorageItem{
			{Key: "tab_state", Value: "redeem"},
			{Key: "captcha_token", Value: "skip-me"},
		},
	)
	if !ok {
		t.Fatal("expected buildResidentStorageRestoreScript to produce script")
	}
	for _, want := range []string{
		"window.top !== window",
		"location.origin !== expectedOrigin",
		"localStorage.getItem(item.key) === null",
		"sessionStorage.getItem(item.key) === null",
		`"https://apikey.casa"`,
		`"theme"`,
		`"tab_state"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("restore script missing %q: %s", want, script)
		}
	}
	for _, forbidden := range []string{"user_password", "totp_seed", "captcha_token"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("restore script leaked sensitive key %q", forbidden)
		}
	}

	if _, ok := buildResidentStorageRestoreScript("https://apikey.casa", []residentStorageItem{{Key: "password", Value: "x"}}, nil); ok {
		t.Fatal("expected ok=false when only sensitive keys remain")
	}
	if _, ok := buildResidentStorageRestoreScript("javascript:alert(1)", []residentStorageItem{{Key: "k", Value: "v"}}, nil); ok {
		t.Fatal("expected ok=false for non-http(s) origin")
	}
}

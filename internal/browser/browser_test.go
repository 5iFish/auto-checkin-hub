package browser

import (
	"bytes"
	"context"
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
	for _, required := range []string{"input,textarea", "one-time-code", "shadowRoot", "IFRAME", "secrets.some", "background:#111", "pointer-events:none"} {
		if !strings.Contains(snapshotScript, required) {
			t.Errorf("遮罩缺少 %s", required)
		}
	}
	if strings.Contains(snapshotScript, "e.value") {
		t.Fatal("截图标注读取了表单值")
	}
	if !strings.Contains(typeScript, "password|secret|token|otp|totp") || !strings.Contains(fillScript, "location.origin") {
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

// 可选的真实浏览器测试仅访问本地 httptest 页面，不需要外部服务或密钥。
func TestRodLocalSmoke(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/check" {
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><input type="password" value="local-secret" style="position:absolute;left:50px;top:50px;width:200px;height:40px"><button style="position:absolute;left:100px;top:150px" onclick="fetch('/check').then(()=>this.id='done')">签到</button><div id="host"></div><script>document.querySelector('#host').attachShadow({mode:'open'}).innerHTML='<button style="position:absolute;left:100px;top:220px">Continue</button>'</script></body></html>`)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := m.Open(ctx, OpenOptions{ProfileKey: "smoke", AllowedOrigins: []string{site.URL}, SensitiveValues: []string{"local-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	goal := Goal{Kind: "browser_action", ResponseURL: site.URL + "/check", ResponseSuccessKey: "success"}
	if _, err := session.Observe(ctx, goal); err != nil {
		t.Fatal(err)
	}
	shot, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(shot.Image))
	if err != nil {
		t.Fatal(err)
	}
	r, g, b, _ := img.At(150, 70).RGBA()
	if r > 0x2000 || g > 0x2000 || b > 0x2000 {
		t.Fatal("密码区域没有被遮罩")
	}
	id := 0
	shadow := false
	for _, mark := range shot.Marks {
		if mark.Text == "签到" {
			id = mark.ID
		}
		if mark.Text == "continue" {
			shadow = true
		}
	}
	if id == 0 || !shadow {
		t.Fatalf("SoM/Shadow DOM 标注失败: %+v", shot.Marks)
	}
	if err := session.Execute(ctx, llm.Decision{Action: llm.ActionClickMark, MarkID: id}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		state, err := session.Observe(ctx, goal)
		if err != nil {
			t.Fatal(err)
		}
		if state.Completed {
			return
		}
		if err := Sleep(ctx, 50*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("未观测到本地签到成功网络响应")
}

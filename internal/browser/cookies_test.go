package browser

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func TestCookieClassificationAndHygieneHelpers(t *testing.T) {
	for _, name := range []string{"cf_clearance", "CF_CLEARANCE", "__cf_ob", "__cf_bm", "_cfuvid", "cf_chl_rc_ni", "cf_chl_2", "__cf_custom"} {
		if !IsCloudflareCookie(name) || !IsTransientOAuthCookie(name) {
			t.Errorf("expected %q to be classified as Cloudflare/transient cookie", name)
		}
	}
	for _, name := range []string{"_ga", "_ga_ABC123", "_gid", "_gat", "_gat_gtag", "_gcl_au"} {
		if !IsTrackingCookie(name) || !IsTransientOAuthCookie(name) {
			t.Errorf("expected %q to be classified as tracking/transient cookie", name)
		}
	}
	for _, name := range []string{"_t", "_forum_session", "authentication_data", "user_session", "connect_sess"} {
		if IsTransientOAuthCookie(name) {
			t.Errorf("legitimate auth cookie %q was falsely marked transient", name)
		}
	}
	for _, name := range []string{"_t", "_forum_session", "authentication_data", "destination_url", "cn", "theme_ids", "g_state"} {
		if !IsLinuxDoForumCookie(name) {
			t.Errorf("expected %q to be classified as linux.do forum cookie", name)
		}
	}
	if ShouldRedactCookieValue("5") || ShouldRedactCookieValue("1234567") || ShouldRedactCookieValue("   abc   ") {
		t.Fatal("short cookie values (<8 chars) must not be added to screenshot redaction list")
	}
	if !ShouldRedactCookieValue("12345678") || !ShouldRedactCookieValue("secret-session-token") {
		t.Fatal("cookie values >= 8 chars should be redacted")
	}

	// Self-healing cleanup rules: clean connect.linux.do stale cookies & host-only non-HttpOnly CF cookies,
	// while preserving genuine HttpOnly .linux.do cf_clearance and normal connect session cookies.
	shouldClean := []Cookie{
		{Name: "cf_clearance", Domain: "connect.linux.do", HTTPOnly: false},
		{Name: "cf_clearance", Domain: "connect.linux.do", HTTPOnly: true},
		{Name: "__cf_ob", Domain: "connect.linux.do", HTTPOnly: false},
		{Name: "_cfuvid", Domain: "connect.linux.do", HTTPOnly: false},
		{Name: "cf_chl_rc_ni", Domain: ".linux.do", HTTPOnly: false},
		{Name: "_t", Domain: "connect.linux.do", HTTPOnly: false},
		{Name: "_ga", Domain: "connect.linux.do", HTTPOnly: false},
		{Name: "cf_clearance", Domain: "linux.do", HTTPOnly: false},
	}
	for _, c := range shouldClean {
		if !ShouldCleanProfileCookie(c) {
			t.Errorf("expected stale cookie to be cleaned: %+v", c)
		}
	}
	shouldKeep := []Cookie{
		{Name: "cf_clearance", Domain: ".linux.do", HTTPOnly: true, Secure: true},
		{Name: "_t", Domain: "linux.do", HTTPOnly: true, Secure: true},
		{Name: "_forum_session", Domain: "linux.do", HTTPOnly: true, Secure: true},
		{Name: "connect_session", Domain: "connect.linux.do", HTTPOnly: true, Secure: true},
	}
	for _, c := range shouldKeep {
		if ShouldCleanProfileCookie(c) {
			t.Errorf("valid cookie must not be cleaned: %+v", c)
		}
		if ShouldSkipSavedCookie(c) {
			t.Errorf("valid cookie must not be skipped from saved browser_cookies: %+v", c)
		}
	}
}

func TestSanitizeUserAgentAndMetadata(t *testing.T) {
	raw := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/149.0.7827.53 Safari/537.36"
	got := SanitizeUserAgent(raw)
	if strings.Contains(got, "HeadlessChrome") || !strings.Contains(got, "Chrome/149.0.7827.53") {
		t.Fatalf("unexpected sanitized UA: %q", got)
	}
	override := stealthUserAgentOverride(raw)
	if override.UserAgentMetadata == nil || override.UserAgentMetadata.Platform != "Linux" {
		t.Fatalf("unexpected UA metadata: %+v", override.UserAgentMetadata)
	}
	for _, brand := range override.UserAgentMetadata.Brands {
		if strings.Contains(brand.Brand, "Headless") {
			t.Fatalf("Headless brand leaked in metadata: %+v", brand)
		}
	}
	if override.UserAgentMetadata.Brands[0].Version != "149" {
		t.Fatalf("expected major version 149, got %+v", override.UserAgentMetadata.Brands[0])
	}
	if fallback := SanitizeUserAgent(""); strings.Contains(fallback, "Headless") || !strings.Contains(fallback, "Chrome/") {
		t.Fatalf("unexpected fallback UA: %q", fallback)
	}
}

func TestRodSelfHealingCleansStaleCookiesAndPreservesDomainHTTPOnly(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dataDir := t.TempDir()
	allowed := []string{"https://connect.linux.do", "https://linux.do"}
	manager := NewManager(Config{DataDir: dataDir, Binary: bin, Stealth: true})

	// Round 1: open persistent profile and directly seed legacy polluted cookies via CDP
	// (simulating pre-fix production profile on disk).
	s1, err := manager.Open(ctx, OpenOptions{ProfileKey: "acct-4", AllowedOrigins: allowed})
	if err != nil {
		t.Fatal(err)
	}
	rs1 := s1.(*rodSession)
	future := proto.TimeSinceEpoch(float64(time.Now().Add(24 * time.Hour).Unix()))
	seed := []*proto.NetworkCookieParam{
		{Name: "cf_clearance", Value: "stale-host-only-cf", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: future},
		{Name: "__cf_ob", Value: "stale-ob-value", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: future},
		{Name: "cf_chl_rc_ni", Value: "2", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: future},
		{Name: "_t", Value: "leaked-forum-cookie", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: future},
		{Name: "cf_clearance", Value: "stale-linuxdo-non-httponly", Domain: "linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: future},
		{Name: "cf_clearance", Value: "valid-domain-httponly-cf", Domain: ".linux.do", Path: "/", Secure: true, HTTPOnly: true, Expires: future},
		{Name: "_t", Value: "valid-forum-session", Domain: "linux.do", Path: "/", Secure: true, HTTPOnly: true, Expires: future},
	}
	if err := rs1.page.Context(ctx).SetCookies(seed); err != nil {
		_ = s1.Close()
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Round 2: reopen same persistent profile; Open() must auto-clean stale connect.linux.do
	// and non-HttpOnly Cloudflare cookies while preserving valid .linux.do HttpOnly cf_clearance.
	s2, err := manager.Open(ctx, OpenOptions{ProfileKey: "acct-4", AllowedOrigins: allowed})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	cookies, err := s2.Cookies(ctx, allowed)
	if err != nil {
		t.Fatal(err)
	}
	var foundValidCF, foundValidForum bool
	for _, c := range cookies {
		if c.Domain == "connect.linux.do" {
			t.Errorf("stale connect.linux.do cookie survived self-healing cleanup: %+v", c)
		}
		if c.Name == "cf_clearance" {
			if c.Domain == ".linux.do" && c.HTTPOnly && c.Value == "valid-domain-httponly-cf" {
				foundValidCF = true
			} else {
				t.Errorf("unexpected cf_clearance cookie remained: %+v", c)
			}
		}
		if c.Name == "_t" && c.Domain == "linux.do" && c.Value == "valid-forum-session" {
			foundValidForum = true
		}
	}
	if !foundValidCF {
		t.Fatalf("valid .linux.do HttpOnly cf_clearance was unexpectedly deleted; cookies=%+v", cookies)
	}
	if !foundValidForum {
		t.Fatalf("valid linux.do _t cookie was unexpectedly deleted; cookies=%+v", cookies)
	}
}

func TestRodStealthFingerprintShortCookieRedactionAnd5xxStatus(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	var mu sync.Mutex
	var gotUA, gotSecCHUA string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotUA = r.Header.Get("User-Agent")
		gotSecCHUA = r.Header.Get("Sec-CH-UA")
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/error520":
			w.WriteHeader(520)
			fmt.Fprint(w, `<html><body style="margin:0;background:#fff;color:#000"><div style="position:absolute;left:20px;top:20px;width:400px;height:40px;font:24px sans-serif">Error reference number: 520</div><div style="position:absolute;left:20px;top:100px;width:400px;height:40px;font:24px sans-serif">secret-cookie-16</div></body></html>`)
		default:
			fmt.Fprint(w, `<html><body style="margin:0;background:#fff;color:#000"><div style="position:absolute;left:20px;top:20px;width:400px;height:40px;font:24px sans-serif">Error reference number: 520</div><div style="position:absolute;left:20px;top:100px;width:400px;height:40px;font:24px sans-serif">secret-cookie-16</div></body></html>`)
		}
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "stealth-mask", AllowedOrigins: []string{site.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// Seed a 1-char cookie ("5") and a 16-char secret cookie ("secret-cookie-16").
	if err := session.SetCookies(ctx, []Cookie{
		{Name: "short_flag", Value: "5", Domain: "127.0.0.1", Path: "/"},
		{Name: "session_secret", Value: "secret-cookie-16", Domain: "127.0.0.1", Path: "/"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := session.Navigate(ctx, site.URL+"/error520"); err != nil {
		t.Fatal(err)
	}

	// Verify navigator.webdriver === false and UA has no HeadlessChrome.
	rs := session.(*rodSession)
	wd, err := rs.page.Context(ctx).Eval(`() => navigator.webdriver`)
	if err != nil {
		t.Fatal(err)
	}
	if wd.Value.Bool() {
		t.Fatal("expected navigator.webdriver to be false under Stealth mode")
	}
	navUA, err := rs.page.Context(ctx).Eval(`() => navigator.userAgent`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(navUA.Value.Str(), "HeadlessChrome") {
		t.Fatalf("navigator.userAgent leaked HeadlessChrome: %q", navUA.Value.Str())
	}
	mu.Lock()
	uaHeader, chHeader := gotUA, gotSecCHUA
	mu.Unlock()
	if strings.Contains(uaHeader, "HeadlessChrome") || strings.Contains(chHeader, "HeadlessChrome") {
		t.Fatalf("HTTP headers leaked HeadlessChrome: UA=%q Sec-CH-UA=%q", uaHeader, chHeader)
	}

	// Verify Observe exposes DocumentStatus == 520.
	state, err := session.Observe(ctx, Goal{Kind: "oauth"})
	if err != nil {
		t.Fatal(err)
	}
	if state.DocumentStatus != 520 {
		t.Fatalf("expected DocumentStatus=520, got %d", state.DocumentStatus)
	}

	// Verify Snapshot does NOT black out "Error reference number: 520" due to 1-char cookie "5",
	// while it DOES black out the 16-char secret cookie text.
	shot, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(shot.Image))
	if err != nil {
		t.Fatal(err)
	}
	// Region around (350, 35) is white space inside the first div (not masked).
	r1, g1, b1, _ := img.At(350, 35).RGBA()
	if r1 < 0x8000 || g1 < 0x8000 || b1 < 0x8000 {
		t.Fatalf("short cookie '5' falsely masked error-code region: rgb=(%x,%x,%x)", r1, g1, b1)
	}
	// Region around (100, 115) inside the secret-cookie-16 div MUST be masked dark (#111).
	r2, g2, b2, _ := img.At(100, 115).RGBA()
	if r2 > 0x2000 || g2 > 0x2000 || b2 > 0x2000 {
		t.Fatalf("16-char secret cookie text was not masked: rgb=(%x,%x,%x)", r2, g2, b2)
	}
}

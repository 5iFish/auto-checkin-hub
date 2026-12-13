package browser

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

func TestRodHTTPProxyAuthentication(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	var authenticated atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("local-user:local-pass"))
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="local-test"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		authenticated.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<body><button id="success">Continue</button></body>`)
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "http-proxy", AllowedOrigins: []string{"http://local-mock.test"}, Proxy: &Proxy{URL: proxy.URL, Username: "local-user", Password: "local-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, "http://local-mock.test/"); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{SuccessSelector: "#success"})
	if err != nil || !state.Completed || authenticated.Load() == 0 {
		t.Fatalf("%+v %v authenticated=%d", state, err, authenticated.Load())
	}
}

func TestRodHTTPProxyWithoutAuthentication(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<body><button id="success">Continue</button></body>`)
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "http-proxy-no-auth", AllowedOrigins: []string{"http://local-mock.test"}, Proxy: &Proxy{URL: proxy.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, "http://local-mock.test/"); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{SuccessSelector: "#success"})
	if err != nil || !state.Completed || proxied.Load() == 0 {
		t.Fatalf("%+v %v proxied=%d", state, err, proxied.Load())
	}
}

func TestRodBlocksCrossOriginRedirectBeforeRequest(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	var calls atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); fmt.Fprint(w, "outside") }))
	defer outside.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL, http.StatusTemporaryRedirect)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := NewManager(Config{DataDir: t.TempDir(), Binary: bin}).Open(ctx, OpenOptions{ProfileKey: "redirect", AllowedOrigins: []string{site.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err == nil {
		t.Fatal("越界导航未返回错误")
	}
	if calls.Load() != 0 {
		t.Fatal("越界重定向已经发出请求")
	}
}

func TestWAFRequiresSuccessfulDocument(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		fmt.Fprint(w, "temporarily unavailable")
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := NewManager(Config{DataDir: t.TempDir(), Binary: bin}).Open(ctx, OpenOptions{ProfileKey: "waf-status", AllowedOrigins: []string{site.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{Kind: "waf"})
	if err != nil {
		t.Fatal(err)
	}
	if state.Completed {
		t.Fatal("错误把 503 错误页认定为通过")
	}
}

package browser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

// startMockSOCKS 只连接本地 httptest，检查 SOCKS5 握手及用户名认证。
func startMockSOCKS(t *testing.T, reject bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	t.Cleanup(func() { listener.Close(); workers.Wait() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				greeting := make([]byte, 3)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				if greeting[0] != 5 || greeting[2] != 2 {
					t.Error("缺少 SOCKS5 认证")
					return
				}
				_, _ = conn.Write([]byte{5, 2})
				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				user := make([]byte, int(header[1]))
				_, _ = io.ReadFull(conn, user)
				size := make([]byte, 1)
				_, _ = io.ReadFull(conn, size)
				pass := make([]byte, int(size[0]))
				_, _ = io.ReadFull(conn, pass)
				if string(user) != "test-user" || string(pass) != "test-pass" {
					t.Error("代理凭据错误")
				}
				if reject {
					_, _ = conn.Write([]byte{1, 1})
					return
				}
				_, _ = conn.Write([]byte{1, 0})
				req := make([]byte, 5)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if req[3] != 3 {
					return
				}
				host := make([]byte, int(req[4]))
				_, _ = io.ReadFull(conn, host)
				port := make([]byte, 2)
				_, _ = io.ReadFull(conn, port)
				if string(host) != "127.0.0.1" {
					t.Error("测试尝试连接非本地地址")
					return
				}
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(string(host), fmt.Sprint(binary.BigEndian.Uint16(port))), time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(upstream, conn)
					if tc, ok := upstream.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					} else {
						upstream.Close()
					}
					close(done)
				}()
				_, _ = io.Copy(conn, upstream)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				} else {
					conn.Close()
				}
				<-done
			}()
		}
	}()
	return listener.Addr().String()
}

func TestAuthenticatedSOCKSBridgeHTTPAndConnect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "through-socks") }))
	defer upstream.Close()
	address := startMockSOCKS(t, false)
	bridge, err := newSOCKSBridge(context.Background(), Proxy{URL: "socks5://" + address, Username: "test-user", Password: "test-pass"})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	proxyURL, _ := url.Parse(bridge.URL())
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	res, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "through-socks" {
		t.Fatal(string(body))
	}
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	target, _ := url.Parse(upstream.URL)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host, target.Host)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("%v %v", response, err)
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.Host)
	response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "through-socks" {
		t.Fatal(string(body))
	}
}

func TestSOCKSRejectsAuthAndCancelledDial(t *testing.T) {
	address := startMockSOCKS(t, true)
	if _, err := dialSOCKS(context.Background(), address, "test-user", "test-pass", "127.0.0.1:80"); err == nil {
		t.Fatal("认证拒绝未生效")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialSOCKS(ctx, address, "test-user", "test-pass", "127.0.0.1:80"); err == nil {
		t.Fatal("取消未生效")
	}
	if _, err := newSOCKSBridge(context.Background(), Proxy{URL: "socks5://127.0.0.1:1", Username: strings.Repeat("a", 256)}); err == nil {
		t.Fatal("接受过长认证")
	}
}

// startMockSOCKSNoAuth accepts the no-auth SOCKS5 method and always dials the
// supplied test target, so Chromium can exercise a local site through SOCKS5.
func startMockSOCKSNoAuth(t *testing.T, target string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	t.Cleanup(func() { listener.Close(); workers.Wait() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				greeting := make([]byte, 2)
				if _, err := io.ReadFull(conn, greeting); err != nil || greeting[0] != 5 {
					return
				}
				methods := make([]byte, int(greeting[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if !bytes.Contains(methods, []byte{0}) {
					_, _ = conn.Write([]byte{5, 0xff})
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				request := make([]byte, 4)
				if _, err := io.ReadFull(conn, request); err != nil || request[1] != 1 {
					return
				}
				switch request[3] {
				case 1:
					_, _ = io.ReadFull(conn, make([]byte, 4))
				case 3:
					length := make([]byte, 1)
					if _, err := io.ReadFull(conn, length); err != nil {
						return
					}
					_, _ = io.ReadFull(conn, make([]byte, int(length[0])))
				case 4:
					_, _ = io.ReadFull(conn, make([]byte, 16))
				default:
					return
				}
				_, _ = io.ReadFull(conn, make([]byte, 2))
				upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				_ = conn.SetDeadline(time.Time{})
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(upstream, conn)
					if tc, ok := upstream.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					} else {
						upstream.Close()
					}
					close(done)
				}()
				_, _ = io.Copy(conn, upstream)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				} else {
					conn.Close()
				}
				<-done
			}()
		}
	}()
	return listener.Addr().String()
}

func TestRodSOCKS5ProxyWithoutAuthentication(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统浏览器")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<body><button id="success">Continue</button></body>`)
	}))
	defer site.Close()
	target, _ := url.Parse(site.URL)
	address := startMockSOCKSNoAuth(t, target.Host)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "socks-no-auth", AllowedOrigins: []string{"http://local-mock.test"}, Proxy: &Proxy{URL: "socks5://" + address}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, "http://local-mock.test/"); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{SuccessSelector: "#success"})
	if err != nil || !state.Completed {
		t.Fatalf("%+v %v", state, err)
	}
}

func TestSOCKS5hBridgeHalfCloseAndRodNoAuth(t *testing.T) {
	// 1. Verify TCP half-close on CONNECT tunnel: client closes write side after sending request,
	// server delays slightly before replying, and full response still arrives without truncation.
	echoServer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoServer.Close()
	go func() {
		conn, err := echoServer.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := io.ReadAll(conn)
		time.Sleep(40 * time.Millisecond)
		_, _ = conn.Write([]byte("HALFCLOSE-OK:" + string(req)))
	}()

	address := startMockSOCKS(t, false)
	bridge, err := newSOCKSBridge(context.Background(), Proxy{URL: "socks5h://" + address, Username: "test-user", Password: "test-pass"})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	proxyURL, _ := url.Parse(bridge.URL())
	rawConn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	targetHost := echoServer.Addr().String()
	fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHost, targetHost)
	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}
	if _, err := io.WriteString(rawConn, "hello-half-close"); err != nil {
		t.Fatal(err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		if err := tc.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "HALFCLOSE-OK:hello-half-close" {
		t.Fatalf("half-close truncated response: got %q", string(reply))
	}

	// 2. Verify Rod accepts socks5h:// without auth.
	bin, found := launcher.LookPath()
	if !found {
		return
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<body><button id="success">Continue</button></body>`)
	}))
	defer site.Close()
	target, _ := url.Parse(site.URL)
	noAuthAddr := startMockSOCKSNoAuth(t, target.Host)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "socks5h-no-auth", AllowedOrigins: []string{"http://local-mock.test"}, Proxy: &Proxy{URL: "socks5h://" + noAuthAddr}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, "http://local-mock.test/"); err != nil {
		t.Fatal(err)
	}
	state, err := session.Observe(ctx, Goal{SuccessSelector: "#success"})
	if err != nil || !state.Completed {
		t.Fatalf("%+v %v", state, err)
	}
}

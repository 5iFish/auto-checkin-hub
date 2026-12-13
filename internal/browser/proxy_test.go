package browser

import (
	"bufio"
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
				go func() { _, _ = io.Copy(upstream, conn); upstream.Close(); close(done) }()
				_, _ = io.Copy(conn, upstream)
				conn.Close()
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

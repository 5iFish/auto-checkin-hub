package browser

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeProxyTCPOnlySucceedsAndFails(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	defer listener.Close()
	if err := ProbeProxy(context.Background(), Proxy{URL: "http://" + listener.Addr().String()}, "", time.Second); err != nil {
		t.Fatalf("reachable proxy must pass: %v", err)
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	_ = closed.Close()
	probeErr := ProbeProxy(context.Background(), Proxy{URL: "http://" + address}, "", time.Second)
	if !IsProxyConnectivityError(probeErr) {
		t.Fatalf("closed proxy port must be a connectivity error, got %v", probeErr)
	}
}

func TestProbeProxyConnectTunnel(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    string
		wantError bool
	}{
		{name: "tunnel established", status: "HTTP/1.1 200 Connection established", wantError: false},
		{name: "policy 4xx is reachable", status: "HTTP/1.1 404 Not Found", wantError: false},
		{name: "auth required", status: "HTTP/1.1 407 Proxy Authentication Required", wantError: true},
		{name: "forbidden", status: "HTTP/1.1 403 Forbidden", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buffer := make([]byte, 1024)
				_, _ = conn.Read(buffer)
				_, _ = io.WriteString(conn, tc.status+"\r\n\r\n")
			}()
			probeErr := ProbeProxy(context.Background(), Proxy{URL: "http://" + listener.Addr().String()}, "example.com:443", 2*time.Second)
			if tc.wantError != IsProxyConnectivityError(probeErr) {
				t.Fatalf("status %q: got err=%v", tc.status, probeErr)
			}
		})
	}
}

func TestProbeProxyRejectsInvalidURL(t *testing.T) {
	if err := ProbeProxy(context.Background(), Proxy{URL: "ftp://127.0.0.1:1080"}, "", time.Second); !IsProxyConnectivityError(err) {
		t.Fatalf("invalid proxy URL must be a connectivity error, got %v", err)
	}
}

func TestIsProxyConnectivityErrorOnlyMatchesProxyFailures(t *testing.T) {
	if IsProxyConnectivityError(errString("浏览器导航失败")) {
		t.Fatal("navigation failure must not be a proxy connectivity error")
	}
	if IsProxyConnectivityError(errString("无法打开浏览器会话")) {
		t.Fatal("browser open failure must not be a proxy connectivity error")
	}
	if !IsProxyConnectivityError(ErrProxyUnreachable) {
		t.Fatal("probe sentinel must be a proxy connectivity error")
	}
	if IsProxyConnectivityError(errString("proxy down")) {
		t.Fatal("plain error text must not be treated as a proxy connectivity error")
	}
}

type errString string

var _ error = errString("")
var _ = errors.Is

func (e errString) Error() string { return string(e) }

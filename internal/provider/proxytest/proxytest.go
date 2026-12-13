// Package proxytest provides local HTTP and SOCKS5 proxies for provider tests.
// It is imported only from _test files and never linked into the server binary.
package proxytest

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type HTTPProxy struct {
	URL      string
	server   *httptest.Server
	connects atomic.Int64
	requests atomic.Int64
}

func (p *HTTPProxy) Connects() int64 { return p.connects.Load() }
func (p *HTTPProxy) Requests() int64 { return p.requests.Load() }

// NewHTTPProxy starts a CONNECT-capable HTTP proxy. When username is set the
// proxy requires Basic proxy authentication. Forwarded plain HTTP requests
// receive an X-Proxy-Used header so targets can prove the proxy path.
func NewHTTPProxy(tb testing.TB, username, password string) *HTTPProxy {
	tb.Helper()
	proxy := &HTTPProxy{}
	expected := ""
	if username != "" || password != "" {
		expected = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}
	proxy.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expected != "" && r.Header.Get("Proxy-Authorization") != expected {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxytest"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if r.Method != http.MethodConnect {
			proxy.requests.Add(1)
			forward(w, r)
			return
		}
		proxy.connects.Add(1)
		upstream, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
		if err != nil {
			http.Error(w, "dial failed", http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		downstream, rw, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = downstream.Close()
			_ = upstream.Close()
			return
		}
		if err := rw.Flush(); err != nil {
			_ = downstream.Close()
			_ = upstream.Close()
			return
		}
		relay(upstream, downstream, rw)
	}))
	proxy.URL = proxy.server.URL
	tb.Cleanup(proxy.server.Close)
	return proxy
}

func forward(w http.ResponseWriter, r *http.Request) {
	req := r.Clone(r.Context())
	req.RequestURI = ""
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("X-Proxy-Used", "1")
	transport := &http.Transport{}
	response, err := transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "proxy request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

// SOCKS5Proxy starts a SOCKS5 proxy with optional username/password auth.
func SOCKS5Proxy(tb testing.TB, username, password string) net.Listener {
	tb.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen socks5: %v", err)
	}
	tb.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5(conn, username, password)
		}
	}()
	return listener
}

func handleSOCKS5(conn net.Conn, username, password string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	method := byte(0)
	if username != "" || password != "" {
		method = 2
	}
	if !bytes.Contains(methods, []byte{method}) {
		_, _ = conn.Write([]byte{5, 0xff})
		return
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return
	}
	if method == 2 {
		if _, err := io.ReadFull(conn, header); err != nil || header[0] != 1 {
			return
		}
		user := make([]byte, int(header[1]))
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return
		}
		pass := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		if string(user) != username || string(pass) != password {
			_, _ = conn.Write([]byte{1, 1})
			return
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return
		}
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	var host string
	switch request[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 10*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upstream.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	relay(upstream, conn, nil)
}

func relay(upstream net.Conn, downstream net.Conn, buffered *bufio.ReadWriter) {
	client := io.Reader(downstream)
	if buffered != nil {
		client = buffered
	}
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(upstream, client)
		done <- struct{}{}
	}()
	_, _ = io.Copy(downstream, upstream)
	_ = upstream.Close()
	_ = downstream.Close()
	<-done
}

func (p *HTTPProxy) String() string { return fmt.Sprintf("http proxy %s", p.URL) }

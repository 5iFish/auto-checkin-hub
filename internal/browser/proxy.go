package browser

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// proxyBridge 为 Chromium 不支持的 SOCKS5 用户名认证提供本地 HTTP 代理。
// 仅监听回环地址，认证凭据不会出现在浏览器命令行或代理 URL 中。
type proxyBridge struct {
	listener  net.Listener
	server    *http.Server
	transport *http.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
}

func newSOCKSBridge(ctx context.Context, proxy Proxy) (*proxyBridge, error) {
	u, err := url.Parse(proxy.URL)
	if err != nil {
		return nil, err
	}
	if len(proxy.Username) > 255 || len(proxy.Password) > 255 {
		return nil, errors.New("SOCKS5 凭据过长")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	bridge := &proxyBridge{listener: listener, ctx: life, cancel: cancel, conns: map[net.Conn]struct{}{}}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialSOCKS(ctx, u.Host, proxy.Username, proxy.Password, address)
	}
	bridge.transport = &http.Transport{DialContext: dial, ResponseHeaderTimeout: 30 * time.Second}
	bridge.server = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			req := r.Clone(life)
			req.RequestURI = ""
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Proxy-Connection")
			response, err := bridge.transport.RoundTrip(req)
			if err != nil {
				http.Error(w, "proxy failed", http.StatusBadGateway)
				return
			}
			defer response.Body.Close()
			for k, vs := range response.Header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(response.StatusCode)
			_, _ = io.Copy(w, response.Body)
			return
		}
		upstream, err := dial(life, "tcp", r.Host)
		if err != nil {
			http.Error(w, "proxy failed", http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			http.Error(w, "unsupported", 500)
			return
		}
		downstream, buf, err := hijacker.Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		bridge.mu.Lock()
		bridge.conns[upstream] = struct{}{}
		bridge.conns[downstream] = struct{}{}
		bridge.mu.Unlock()
		defer func() {
			upstream.Close()
			downstream.Close()
			bridge.mu.Lock()
			delete(bridge.conns, upstream)
			delete(bridge.conns, downstream)
			bridge.mu.Unlock()
		}()
		if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err := buf.Flush(); err != nil {
			return
		}
		closeWrite := func(conn net.Conn) {
			type halfCloser interface{ CloseWrite() error }
			if hc, ok := conn.(halfCloser); ok {
				_ = hc.CloseWrite()
				return
			}
			_ = conn.Close()
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, buf)
			closeWrite(upstream)
			close(done)
		}()
		_, _ = io.Copy(downstream, upstream)
		closeWrite(downstream)
		<-done
	})}
	go func() { _ = bridge.server.Serve(listener) }()
	go func() { <-life.Done(); _ = bridge.Close() }()
	return bridge, nil
}
func (b *proxyBridge) URL() string { return "http://" + b.listener.Addr().String() }
func (b *proxyBridge) Close() error {
	b.cancel()
	b.transport.CloseIdleConnections()
	b.mu.Lock()
	for c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
	return b.server.Close()
}

func dialSOCKS(ctx context.Context, proxyAddress, username, password, address string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(proxyAddress); err != nil {
		proxyAddress = net.JoinHostPort(proxyAddress, "1080")
	}
	dialer := net.Dialer{Timeout: 20 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	deadline := time.Now().Add(20 * time.Second)
	if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	method := byte(0)
	if username != "" || password != "" {
		method = 2
	}
	if _, err = conn.Write([]byte{5, 1, method}); err != nil {
		return nil, err
	}
	header := make([]byte, 2)
	if _, err = io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[1] != method {
		return nil, errors.New("SOCKS5 不支持配置的认证方式")
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(username))}, []byte(username)...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, []byte(password)...)
		if _, err = conn.Write(auth); err != nil {
			return nil, err
		}
		if _, err = io.ReadFull(conn, header); err != nil {
			return nil, err
		}
		if header[0] != 1 || header[1] != 0 {
			return nil, errors.New("SOCKS5 认证失败")
		}
	}
	host, portString, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portString)
	if err != nil || port < 1 || port > 65535 || len(host) > 255 {
		return nil, errors.New("无效的代理目标地址")
	}
	request := []byte{5, 1, 0, 3, byte(len(host))}
	request = append(request, []byte(host)...)
	request = append(request, byte(port>>8), byte(port))
	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return nil, errors.New("SOCKS5 连接失败")
	}
	length := 0
	switch reply[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		var n [1]byte
		if _, err = io.ReadFull(conn, n[:]); err != nil {
			return nil, err
		}
		length = int(n[0])
	default:
		return nil, errors.New("无效的 SOCKS5 地址类型")
	}
	bound := make([]byte, length+2)
	if _, err = io.ReadFull(conn, bound); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

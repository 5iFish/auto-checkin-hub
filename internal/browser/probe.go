package browser

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrProxyUnreachable 表示代理本身不可达或拒绝建立隧道，属于真正的代理连通性故障。
// 浏览器启动失败、页面导航失败、站点挑战都不属于此类。
var ErrProxyUnreachable = errors.New("代理不可达")

// IsProxyConnectivityError 判断错误是否属于真正的代理连通性故障。
func IsProxyConnectivityError(err error) bool { return errors.Is(err, ErrProxyUnreachable) }

func proxyHostPort(raw string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "", "", errors.New("无效的代理地址")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", "", errors.New("不支持的代理协议")
	}
	host := parsed.Hostname()
	if host == "" {
		return "", "", errors.New("无效的代理地址")
	}
	port := parsed.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return scheme, net.JoinHostPort(host, port), nil
}

// ProbeProxy 只验证代理本身的连通性：建立到代理的 TCP 连接；HTTP(S) 代理再用 CONNECT 探测隧道。
// target 形如 host:port，仅用于 CONNECT 探测；为空时只做 TCP 连通性检查。
// 只有“连不上代理 / 代理无响应 / 代理拒绝认证或隧道”才算代理故障；其余一律视为代理可达，
// 页面挑战、登录页、站点 5xx 都不会影响结果。
func ProbeProxy(ctx context.Context, proxy Proxy, target string, timeout time.Duration) error {
	scheme, address, err := proxyHostPort(proxy.URL)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProxyUnreachable, err)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", address)
	if err != nil {
		return fmt.Errorf("%w: 无法连接代理 %s", ErrProxyUnreachable, address)
	}
	defer conn.Close()
	if scheme != "http" && scheme != "https" {
		// SOCKS5 由 bridge / Chromium 自行握手，此处只确认代理端口可达。
		return nil
	}
	if strings.TrimSpace(target) == "" {
		return nil
	}
	deadline := time.Now().Add(timeout)
	if d, ok := probeCtx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if scheme == "https" {
		parsed, parseErr := url.Parse(strings.TrimSpace(proxy.URL))
		if parseErr != nil {
			return fmt.Errorf("%w: 无效的代理地址", ErrProxyUnreachable)
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: parsed.Hostname()})
		if err := tlsConn.HandshakeContext(probeCtx); err != nil {
			return fmt.Errorf("%w: 代理 TLS 握手失败 %s", ErrProxyUnreachable, address)
		}
		conn = tlsConn
	}
	request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if proxy.Username != "" || proxy.Password != "" {
		credential := base64.StdEncoding.EncodeToString([]byte(proxy.Username + ":" + proxy.Password))
		request += "Proxy-Authorization: Basic " + credential + "\r\n"
	}
	request += "Proxy-Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		return fmt.Errorf("%w: 代理隧道请求写入失败 %s", ErrProxyUnreachable, address)
	}
	header := make([]byte, 12)
	n, err := conn.Read(header)
	if err != nil || n < 12 {
		return fmt.Errorf("%w: 代理无响应 %s", ErrProxyUnreachable, address)
	}
	status, err := strconv.Atoi(strings.TrimSpace(string(header[9:12])))
	if err != nil {
		return fmt.Errorf("%w: 代理响应无法解析 %s", ErrProxyUnreachable, address)
	}
	switch {
	case status == http.StatusOK:
		return nil
	case status == http.StatusProxyAuthRequired || status == http.StatusForbidden:
		return fmt.Errorf("%w: 代理拒绝认证或隧道 %s (HTTP %d)", ErrProxyUnreachable, address, status)
	default:
		// 其余状态（例如策略性 4xx 或上游 5xx）无法证明代理本身故障，不计入代理健康。
		return nil
	}
}

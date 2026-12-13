package provider

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ProxyConfig is one account-bound egress proxy. URL never contains userinfo;
// credentials travel separately so they are not rendered in logs or lists.
type ProxyConfig struct {
	URL      string
	Username string
	Password string
}

type proxyTransportContextKey struct{}

func ContextWithProxyTransport(ctx context.Context, transport *http.Transport) context.Context {
	return context.WithValue(ctx, proxyTransportContextKey{}, transport)
}

func ProxyTransportFromContext(ctx context.Context) (*http.Transport, bool) {
	transport, ok := ctx.Value(proxyTransportContextKey{}).(*http.Transport)
	return transport, ok
}

// NewProxyTransport builds a zero-CGO transport for HTTP(S) and SOCKS5
// proxies. http.Transport applies the username/password in the proxy URL for
// both schemes, so authenticated SOCKS5 needs no extra dependency.
func NewProxyTransport(config ProxyConfig) (*http.Transport, error) {
	parsed, err := url.Parse(strings.TrimSpace(config.URL))
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid proxy URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("proxy URL must use HTTP(S) or SOCKS5")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Path = ""
	parsed.RawPath = ""
	if parsed.User != nil {
		if config.Username == "" {
			config.Username = parsed.User.Username()
		}
		if config.Password == "" {
			config.Password, _ = parsed.User.Password()
		}
		parsed.User = nil
	}
	if config.Username != "" || config.Password != "" {
		parsed.User = url.UserPassword(config.Username, config.Password)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("unsupported default HTTP transport")
	}
	transport := base.Clone()
	transport.Proxy = http.ProxyURL(parsed)
	return transport, nil
}

// ApplyProxyTransport reuses the operation-wide proxy transport while keeping
// the caller's cookie jar, timeout and redirect policy.
func ApplyProxyTransport(ctx context.Context, client *http.Client) *http.Client {
	transport, ok := ProxyTransportFromContext(ctx)
	if !ok || client == nil {
		return client
	}
	clone := *client
	clone.Transport = transport
	return &clone
}

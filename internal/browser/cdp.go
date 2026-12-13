package browser

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// resolveCDP 支持完整 ws(s) 地址及浏览器 /json/version HTTP 发现端点。
func resolveCDP(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("CDP 地址无效")
	}
	if u.Scheme == "ws" || u.Scheme == "wss" {
		return raw, nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("CDP 地址需要 HTTP(S) 或 WS(S)")
	}
	if !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/json/version") {
		u.Path = strings.TrimRight(u.Path, "/") + "/json/version"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return "", errors.New("无法发现远程 CDP 端点")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return "", errors.New("远程 CDP 发现请求失败")
	}
	var info struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&info); err != nil {
		return "", errors.New("远程 CDP 发现响应无效")
	}
	ws, err := url.Parse(info.WebSocketDebuggerURL)
	if err != nil || ws.Host == "" || ws.User != nil || (ws.Scheme != "ws" && ws.Scheme != "wss") {
		return "", errors.New("远程 CDP 未提供有效 WebSocket 地址")
	}
	return ws.String(), nil
}

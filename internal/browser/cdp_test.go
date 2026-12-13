package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCDPDiscovery(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/version" {
			t.Errorf("%s", r.URL.Path)
		}
		fmt.Fprint(w, `{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/mock"}`)
	}))
	defer server.Close()
	got, err := resolveCDP(ctx, server.URL)
	if err != nil || got != "ws://127.0.0.1:9222/devtools/browser/mock" {
		t.Fatalf("%s %v", got, err)
	}
	if got, err := resolveCDP(ctx, "wss://remote.test/devtools/browser/1"); err != nil || got == "" {
		t.Fatalf("%s %v", got, err)
	}
	for _, value := range []string{"file:///bad", "tcp://127.0.0.1:1", "http://dummy:dummy@127.0.0.1:1"} {
		if _, err := resolveCDP(ctx, value); err == nil {
			t.Fatalf("接受 %s", value)
		}
	}
	for _, response := range []string{`{}`, `broken`, `{"webSocketDebuggerUrl":"file:///x"}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, response) }))
		if _, err := resolveCDP(ctx, server.URL); err == nil {
			t.Fatalf("接受 %s", response)
		}
		server.Close()
	}
}

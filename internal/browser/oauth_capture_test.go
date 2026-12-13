package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

func TestOAuthCallbackCapturedBeforeNetworkExchange(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有本地浏览器")
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/callback?state=expected&code=one-use", 302)
			return
		}
		if r.URL.Path == "/callback" {
			calls.Add(1)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	goal := Goal{Kind: "oauth", CallbackURL: server.URL + "/callback", OAuthState: "expected"}
	s, err := NewManager(Config{DataDir: t.TempDir(), Binary: bin}).Open(ctx, OpenOptions{ProfileKey: "capture", AllowedOrigins: []string{server.URL}, Goal: goal})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Navigate(ctx, server.URL+"/start"); err != nil {
		t.Fatal(err)
	}
	state, err := s.Observe(ctx, goal)
	if err != nil || !state.Completed || state.Code != "one-use" {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if calls.Load() != 0 {
		t.Fatal("browser consumed OAuth code before provider")
	}
}

package newapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestOAuthChallengeReturnsRotatedProviderCookie(t *testing.T) {
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=old") {
			t.Errorf("old session cookie missing: %q", r.Header.Get("Cookie"))
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "cf-chl challenge-platform")
	}))
	defer providerServer.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client"}))
		case "/api/oauth/state":
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "state"}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	p := New(site.Client())
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: providerServer.URL + "/authorize", CookieDomain: "127.0.0.1"}
	_, err := p.oauthLogin(context.Background(), testSession(site.URL, provider.Credentials{"oauth_provider": []byte("github"), "oauth_cookie": []byte("session=old")}))
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected structured challenge: %v", err)
	}
	if string(challenge.Rotated["oauth_cookie"]) != "session=rotated" {
		t.Fatalf("rotated third-party cookie missing: %#v", challenge.Rotated)
	}
}

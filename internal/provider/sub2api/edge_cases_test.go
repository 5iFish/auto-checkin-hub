package sub2api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestPostOnlyCheckinAndDuplicateError(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/status") {
			http.NotFound(w, r)
			return
		}
		if r.Method == "GET" {
			w.WriteHeader(405)
			return
		}
		posts++
		fmt.Fprint(w, `{"code":400,"message":"already checked in today"}`)
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.CheckIn.APIPath = "/custom"
	p := New(server.Client())
	result, err := p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded {
		t.Fatalf("duplicate result=%+v err=%v", result, err)
	}
	_, err = p.CheckIn(context.Background(), session)
	if err != nil || posts != 1 {
		t.Fatalf("local idempotency posts=%d err=%v", posts, err)
	}
}

func TestHangingSpeculativeCheckinPathFallsThrough(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/user/checkin", "/api/v1/user/checkin/status", "/api/user/checkin":
			http.NotFound(w, r)
		case "/api/v1/checkin":
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server does not support hijacking")
				return
			}
			conn, _, err := hijacker.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case "/api/v1/users/checkin":
			reply(w, map[string]any{"checked_in_today": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	result, err := New(server.Client()).CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Message != "already checked in today" {
		t.Fatalf("an unreachable speculative path must not hide a later working endpoint: result=%+v err=%v", result, err)
	}
}

func TestRefreshUnsupportedHTMLReloginAndInvalidRefreshFallback(t *testing.T) {
	for _, status := range []int{200, 400, 401} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/auth/refresh":
					w.WriteHeader(status)
					fmt.Fprint(w, "<html>legacy frontend</html>")
				case "/api/v1/auth/login":
					reply(w, map[string]any{"access_token": "legacy-token"})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			session := testSession(server.URL, provider.Credentials{"refresh_token": []byte("expired"), "username": []byte("user@example.test"), "password": []byte("secret")})
			bundle, err := New(server.Client()).Refresh(context.Background(), session)
			if err != nil || string(bundle["access_token"]) != "legacy-token" || len(session.Credentials["refresh_token"]) != 0 {
				t.Fatalf("fallback err=%v", err)
			}
		})
	}
}

func TestJSONTurnstileAndMissingTOTPAreStructured(t *testing.T) {
	for _, totp := range []bool{false, true} {
		t.Run(fmt.Sprint(totp), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if totp {
					reply(w, map[string]any{"requires_2fa": true, "temp_token": "temporary"})
				} else {
					fmt.Fprint(w, `{"code":400,"message":"TURNSTILE_REQUIRED"}`)
				}
			}))
			defer server.Close()
			session := testSession(server.URL, provider.Credentials{"username": []byte("user"), "password": []byte("secret")})
			session.Account.AuthMode = "password"
			_, err := New(server.Client()).GetProfile(context.Background(), session)
			var challenge *ChallengeError
			if !errors.As(err, &challenge) || !errors.Is(err, provider.ErrChallengeRequired) {
				t.Fatalf("challenge=%v", err)
			}
			if !totp && challenge.Challenge.Type != provider.ChallengeTurnstile {
				t.Fatalf("type=%v", challenge.Challenge.Type)
			}
		})
	}
}

func TestLoginWithoutObservedRewardNeverSucceeds(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			reply(w, map[string]any{"access_token": "new"})
		case "/api/v1/auth/me":
			reply(w, map[string]any{"id": 1, "balance": 100})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"username": []byte("user"), "password": []byte("secret")})
	session.Account.AuthMode = "password"
	session.Account.CheckInMode = "login"
	result, err := New(server.Client()).CheckIn(context.Background(), session)
	if err != nil || result.Succeeded {
		t.Fatalf("unobserved reward: %+v %v", result, err)
	}
}

func TestPaginationHonorsServerPageSize(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		reply(w, map[string]any{"total": 2, "items": []any{map[string]any{"created_at": time.Now().Unix()}}})
	}))
	defer server.Close()
	rows, supported, err := New(server.Client()).usageRows(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("token")}), "/api/v1/usage", time.Now().Add(-time.Hour), time.Now())
	if err != nil || !supported || len(rows) != 2 || calls != 2 {
		t.Fatalf("pagination len=%d calls=%d err=%v", len(rows), calls, err)
	}
}

func TestOAuthIdPWAFCookiesStayOnIdP(t *testing.T) {
	var base string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "cf_clearance=idp-only") {
			w.WriteHeader(403)
			fmt.Fprint(w, "<html>cf-chl</html>")
			return
		}
		http.Redirect(w, r, base+"/return?state=state&code=code", 302)
	}))
	defer idp.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "idp-only") {
			t.Error("IdP clearance leaked to site")
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/start"):
			reply(w, map[string]any{"authorize_url": idp.URL + "/authorize?state=state"})
		case strings.HasSuffix(r.URL.Path, "/callback"):
			reply(w, map[string]any{"access_token": "new"})
		case r.URL.Path == "/api/v1/auth/me":
			reply(w, map[string]any{"id": 1, "balance": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	base = site.URL
	p := New(site.Client())
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL}
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("login=session")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	_, err := p.GetProfile(context.Background(), session)
	if !errors.Is(err, provider.ErrChallengeRequired) {
		t.Fatal(err)
	}
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Cookies: map[string]string{"cf_clearance": "idp-only"}})
	_, err = p.GetProfile(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
}

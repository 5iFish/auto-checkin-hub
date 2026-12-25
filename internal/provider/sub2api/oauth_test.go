package sub2api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestOAuthGETPOSTAndCallbackFragmentCompatibility(t *testing.T) {
	for _, channel := range []string{"github", "linuxdo"} {
		for _, legacy := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/legacy=%v", channel, legacy), func(t *testing.T) {
				var base string
				idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.Contains(r.Header.Get("Cookie"), "third_party=session") || r.Header.Get("Authorization") != "" || strings.Contains(r.Header.Get("Cookie"), "site_state") {
						t.Error("IdP credentials not isolated")
					}
					http.SetCookie(w, &http.Cookie{Name: "third_party", Value: "rotated", Path: "/"})
					http.Redirect(w, r, base+"/return?code=authorization-code&state=oauth-state", 302)
				}))
				defer idp.Close()
				posts, gets, callbacks := 0, 0, 0
				site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/api/v1/auth/oauth/" + channel + "/start":
						if r.Method == "POST" {
							posts++
							if legacy {
								w.WriteHeader(405)
								return
							}
						} else {
							gets++
						}
						http.SetCookie(w, &http.Cookie{Name: "site_state", Value: "oauth-state", Path: "/api/v1/auth/oauth/" + channel})
						location := idp.URL + "/authorize?state=oauth-state"
						if legacy {
							http.Redirect(w, r, location, 302)
						} else {
							reply(w, map[string]any{"authorize_url": location})
						}
					case "/api/v1/auth/oauth/" + channel + "/callback":
						if !legacy && r.Method == "GET" {
							w.WriteHeader(405)
							return
						}
						callbacks++
						if !strings.Contains(r.Header.Get("Cookie"), "site_state=oauth-state") || strings.Contains(r.Header.Get("Cookie"), "third_party") {
							t.Error("missing state cookie or leaked IdP cookie")
						}
						code, state := r.URL.Query().Get("code"), r.URL.Query().Get("state")
						if r.Method == "POST" {
							var data map[string]string
							_ = json.NewDecoder(r.Body).Decode(&data)
							code, state = data["code"], data["state"]
						}
						if code != "authorization-code" || state != "oauth-state" {
							t.Error("callback code/state mismatch")
						}
						if legacy {
							http.Redirect(w, r, "/oauth/callback#access_token=oauth-access&refresh_token=oauth-refresh&expires_in=3600", 302)
						} else {
							reply(w, map[string]any{"access_token": "oauth-access", "refresh_token": "oauth-refresh"})
						}
					case "/api/v1/auth/me":
						reply(w, map[string]any{"id": 1, "username": "oauth-user", "balance": 1})
					default:
						http.NotFound(w, r)
					}
				}))
				defer site.Close()
				base = site.URL
				p := New(site.Client())
				p.OAuthEndpoints[channel] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
				session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("third_party=session")})
				session.Account.AuthMode = "oauth"
				session.Account.Config.OAuthProvider = channel
				profile, err := p.GetProfile(context.Background(), session)
				if err != nil || profile.Username != "oauth-user" || callbacks != 1 || posts != 1 || legacy && gets != 1 || !legacy && gets != 0 {
					t.Fatalf("profile=%+v calls=%d/%d/%d err=%v", profile, posts, gets, callbacks, err)
				}
				if string(session.Credentials["refresh_token"]) != "oauth-refresh" || !strings.Contains(string(session.Credentials["oauth_cookie"]), "rotated") {
					t.Fatal("OAuth rotation not retained")
				}
				if session.Runtime.OAuthState != "" {
					t.Fatal("consumed OAuth state was retained and could replay a one-time code")
				}
			})
		}
	}
}

func TestOAuthConsentWAFAndUnexpectedRedirectChallenges(t *testing.T) {
	for _, kind := range []string{"consent", "waf", "redirect", "bad-state"} {
		t.Run(kind, func(t *testing.T) {
			var base string
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "consent":
					fmt.Fprint(w, "<html>Authorize application</html>")
				case "waf":
					w.WriteHeader(403)
					fmt.Fprint(w, "<html>cf-chl challenge-platform</html>")
				case "redirect":
					http.Redirect(w, r, "https://unexpected.example/authorize", 302)
				case "bad-state":
					http.Redirect(w, r, base+"/callback?code=code&state=wrong", 302)
				}
			}))
			defer idp.Close()
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/start") {
					reply(w, map[string]any{"authorize_url": idp.URL + "/authorize?state=expected"})
					return
				}
				t.Error("unexpected callback after challenge")
			}))
			defer site.Close()
			base = site.URL
			p := New(site.Client())
			p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL}
			session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("session=private")})
			session.Account.AuthMode = "oauth"
			session.Account.Config.OAuthProvider = "github"
			_, err := p.GetProfile(context.Background(), session)
			var challenge *ChallengeError
			if !errors.As(err, &challenge) || !errors.Is(err, provider.ErrChallengeRequired) || challenge.Challenge.Metadata["state"] != "expected" {
				t.Fatalf("challenge: %v", err)
			}
			if kind == "waf" && challenge.Challenge.Type != provider.ChallengeWAF {
				t.Fatalf("wrong challenge: %+v", challenge.Challenge)
			}
		})
	}
}

func TestOAuthRejectsUntrustedCookieDestination(t *testing.T) {
	contacted := false
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacted = true }))
	defer attacker.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"authorize_url": attacker.URL + "/authorize?state=x"})
	}))
	defer site.Close()
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("secret=cookie")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	_, err := New(site.Client()).GetProfile(context.Background(), session)
	if !errors.Is(err, provider.ErrChallengeRequired) || contacted {
		t.Fatalf("untrusted origin contacted=%v err=%v", contacted, err)
	}
}

func TestOAuthSolverCodeResumesSavedState(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/callback") {
			if r.URL.Query().Get("code") != "solver-code" || r.URL.Query().Get("state") != "saved-state" {
				t.Error("invalid resumed state")
			}
			reply(w, map[string]any{"access_token": "resumed"})
			return
		}
		if r.URL.Path == "/api/v1/auth/me" {
			reply(w, map[string]any{"id": 1, "balance": 1})
			return
		}
		http.NotFound(w, r)
	}))
	defer site.Close()
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Code: "solver-code"})
	session := testSession(site.URL, provider.Credentials{})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	session.Runtime.OAuthState = "saved-state"
	_, err := New(site.Client()).GetProfile(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if sameOrigin(&url.URL{Scheme: "https", Host: "github.com"}, &url.URL{Scheme: "http", Host: "github.com"}) {
		t.Fatal("scheme downgrade allowed")
	}
}

func TestOAuthWithoutCookieTriggersChallengeWhenCredentialsPresent(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/oauth/linuxdo/start" {
			reply(w, map[string]any{
				"authorize_url": "https://connect.linux.do/oauth2/authorize?client_id=cid&state=sub2-state&response_type=code",
				"state":         "sub2-state",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer site.Close()

	session := testSession(site.URL, provider.Credentials{
		"oauth_username": []byte("alice"),
		"oauth_password": []byte("secret"),
	})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "linuxdo"
	_, err := New(site.Client()).GetProfile(context.Background(), session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth when cookie missing but credentials present, got: %v", err)
	}
	if challenge.Challenge.Type != provider.ChallengeOAuth {
		t.Fatalf("expected ChallengeOAuth, got %s", challenge.Challenge.Type)
	}
	if challenge.Challenge.Metadata["provider"] != "linuxdo" || challenge.Challenge.Metadata["state"] != "sub2-state" || challenge.Challenge.Metadata["callback_url"] != site.URL+"/api/v1/auth/oauth/linuxdo/callback" {
		t.Fatalf("unexpected challenge metadata: %#v", challenge.Challenge.Metadata)
	}
	if !strings.HasPrefix(challenge.Challenge.URL, "https://connect.linux.do/oauth2/authorize?") {
		t.Fatalf("unexpected challenge URL: %s", challenge.Challenge.URL)
	}
}

package sub2api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestSiteVerificationUsesWebLogin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		status int
		body   string
	}{
		{"login redirect", "/api/v1/auth/login", 302, ""},
		{"login HTML", "/api/v1/auth/login", 200, "<html>login</html>"},
		{"login challenge", "/api/v1/auth/login", 403, `{"message":"challenge required"}`},
		{"refresh challenge", "/api/v1/auth/refresh", 403, `<html>challenge-platform</html>`},
		{"profile challenge", "/api/v1/auth/me", 403, `<html>Authorization required</html>`},
		{"profile redirect after refresh", "/api/v1/auth/me", 302, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.path == "/api/v1/auth/me" && tc.status == 302 {
					if r.URL.Path == "/app/api/v1/auth/login" {
						reply(w, map[string]string{"access_token": "renewed"})
						return
					}
					if r.Header.Get("Authorization") != "Bearer renewed" {
						w.WriteHeader(401)
						return
					}
				}
				if r.URL.Path != "/app"+tc.path {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				w.Header().Set("Location", "https://untrusted.invalid/redirect")
				w.Header().Set("Retry-After", "17")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer site.Close()
			creds := provider.Credentials{"username": []byte("test"), "password": []byte("fixture")}
			switch tc.path {
			case "/api/v1/auth/me":
				creds["access_token"] = []byte("old")
			case "/api/v1/auth/refresh":
				creds["refresh_token"] = []byte("old")
			}
			_, err := New(site.Client()).GetProfile(context.Background(), testSession(site.URL+"/app/", creds))
			var challenge *ChallengeError
			if !errors.As(err, &challenge) {
				t.Fatalf("expected site verification, got %v", err)
			}
			if challenge.Challenge.URL != site.URL+"/app/login" || challenge.Challenge.Type == provider.ChallengeOAuth || challenge.RetryAfter != 17*time.Second {
				t.Fatalf("unexpected challenge %+v retry=%v", challenge.Challenge, challenge.RetryAfter)
			}
			if tc.path == "/api/v1/auth/login" || tc.name == "profile redirect after refresh" {
				if challenge.Challenge.Metadata["action"] != "login" {
					t.Fatalf("session renewal challenge must retain the login goal, metadata=%v", challenge.Challenge.Metadata)
				}
			}
		})
	}
}

func TestPageChallengePreservesOAuthFlow(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the identity provider should only be returned as an OAuth destination")
	}))
	defer idp.Close()
	authorize := idp.URL + "/authorize?state=test-state"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]string{"authorize_url": authorize})
	}))
	defer site.Close()
	session := testSession(site.URL, provider.Credentials{})
	session.Account.AuthMode = "oauth"
	session.Account.CheckInMode = "browser_action"
	session.Account.Config.OAuthProvider = "github"
	session.Account.Config.CheckIn.PagePath = "/custom/claim"
	p := New(site.Client())
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
	_, err := p.CaptureBrowserBaseline(context.Background(), session)
	var c *ChallengeError
	if !errors.As(err, &c) || c.Challenge.URL != authorize || c.Challenge.Metadata["action"] != "oauth" || c.Challenge.Metadata["state"] != "test-state" {
		t.Fatalf("expected the explicit OAuth challenge, got %v", err)
	}
}

func TestInvalidPageRejectedBeforeLogin(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid page reached API preflight")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer site.Close()
	session := testSession(site.URL, provider.Credentials{
		"username": []byte("test"), "password": []byte("fixture"),
	})
	session.Account.CheckInMode = "browser_action"
	session.Account.Config.CheckIn.PagePath = "//untrusted.invalid/claim"
	if _, err := New(site.Client()).CaptureBrowserBaseline(context.Background(), session); err == nil || isChallengeError(err) {
		t.Fatalf("expected invalid page error, got %v", err)
	}
}

func TestNegatedClaimTextCannotBeReportedAlreadyCheckedIn(t *testing.T) {
	for _, text := range []string{"未领取", "尚未领取", "还未领取", "未能领取", "not claimed", "not yet claimed"} {
		if isAlreadyCheckedInMessage(text) {
			t.Errorf("%q incorrectly classified as already checked in", text)
		}
		if hasCheckInSuccessMessage(text) {
			t.Errorf("%q incorrectly classified as successful", text)
		}
	}
}

func TestCheckInRuleAndDuplicateMessages(t *testing.T) {
	for _, msg := range []string{"领取成功后可使用积分", "若本轮已领取不再发放", "If you already claimed today, come back tomorrow", "满足条件即可签到", "本轮未签到", "not yet checked in"} {
		if isAlreadyCheckedInMessage(msg) || hasCheckInSuccessMessage(msg) {
			t.Errorf("rule or negation counted as proof: %q", msg)
		}
	}
	for _, msg := range []string{"今日已领取，请勿重复领取", "already claimed", "本轮已领取"} {
		if !isAlreadyCheckedInMessage(msg) {
			t.Errorf("lost duplicate: %q", msg)
		}
	}
}

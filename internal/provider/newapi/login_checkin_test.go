package newapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestLoginCheckinUsesQuotaAndAllowanceEvidence(t *testing.T) {
	loginDone := false
	loginCalls := 0
	today := time.Now().In(mustTimezone(t, "Asia/Shanghai")).Format("2006-01-02")
	yesterday := time.Now().In(mustTimezone(t, "Asia/Shanghai")).AddDate(0, 0, -1).Format("2006-01-02")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/self":
			quota, allowance := int64(100), yesterday
			last := time.Now().Add(-24 * time.Hour).Unix()
			if loginDone {
				quota, allowance, last = 150, today, time.Now().Unix()
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 9, "username": "login-user", "quota": quota, "used_quota": 30, "last_login_time": last, "setting": map[string]any{"allowance_date": allowance}}))
		case "/api/user/login/encryption-key":
			fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": false}))
		case "/api/user/login":
			loginCalls++
			loginDone = true
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != "password" || body["username"] != "login-user" {
				t.Errorf("password login payload mismatch: %#v", body)
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": "fresh-token", "access_expires_at": time.Now().Add(time.Hour).Unix(), "session": map[string]any{"sid": "sid", "expires_at": time.Now().Add(time.Hour).Unix()}, "user": map[string]any{"id": 9, "username": "login-user"}}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("old-token"), "username": []byte("login-user"), "password": []byte("password")})
	session.Account.AuthMode = "password"
	session.Account.CheckInMode = "login"
	session.Account.Config.UserID = "9"
	session.Account.Timezone = "Asia/Shanghai"
	result, err := p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || loginCalls != 1 || string(session.Credentials["access_token"]) != "fresh-token" {
		t.Fatalf("login check-in failed: result=%+v calls=%d err=%v", result, loginCalls, err)
	}
	result, err = p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || loginCalls != 1 || result.Message != "already checked in today" {
		t.Fatalf("same-day login check-in should not repeat: result=%+v calls=%d err=%v", result, loginCalls, err)
	}
}

func TestLoginWithoutBaselineRequiresAllowanceDateEvidence(t *testing.T) {
	today := time.Now().In(mustTimezone(t, "Asia/Shanghai"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login/encryption-key":
			fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": false}))
		case "/api/user/login":
			fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": "fresh-token", "access_expires_at": time.Now().Add(time.Hour).Unix(), "session": map[string]any{"sid": "sid", "expires_at": time.Now().Add(time.Hour).Unix()}, "user": map[string]any{"id": 9, "username": "login-user"}}))
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 9, "username": "login-user", "quota": 100, "used_quota": 30, "last_login_time": today.Unix(), "setting": map[string]any{"allowance_date": today.AddDate(0, 0, -1).Format("2006-01-02")}}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"username": []byte("login-user"), "password": []byte("password")})
	session.Account.AuthMode = "password"
	session.Account.CheckInMode = "login"
	session.Account.Timezone = "Asia/Shanghai"
	result, err := p.CheckIn(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if result.Succeeded {
		t.Fatalf("login without same-day allowance evidence must not be considered a check-in: %+v", result)
	}
}

func mustTimezone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

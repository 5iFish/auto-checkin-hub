package newapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func envelopeJSON(data any) string {
	raw, _ := json.Marshal(data)
	return `{"success":true,"data":` + string(raw) + `}`
}
func testSession(base string, creds provider.Credentials) provider.Session {
	return provider.Session{
		Account:         provider.SiteAccount{ID: 1, Name: "test", SiteType: provider.SiteNewAPI, BaseURL: base, Timezone: "UTC"},
		Credentials:     creds,
		Runtime:         &provider.AccountRuntimeState{},
		BrowserBaseline: &provider.BrowserActionBaseline{},
	}
}

func TestProbeAndPATProfileIdentity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_enabled": true, "turnstile_check": true, "github_oauth": true, "quota_per_unit": 500000}))
		case "/api/user/self":
			if r.Header.Get("Authorization") != "Bearer pat-secret" || r.Header.Get("New-Api-User") == "" {
				t.Errorf("auth headers missing: %v", r.Header)
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 42, "username": "alice", "email": "a@example.test", "quota": 1230000, "used_quota": 400000}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	caps, err := p.Probe(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !caps.CheckIn || !caps.Turnstile || !caps.OAuth {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	session42 := testSession(server.URL, provider.Credentials{"access_token": []byte("pat-secret")})
	session42.Account.Config.UserID = "42"
	profile, err := p.GetProfile(context.Background(), session42)
	if err != nil {
		t.Fatal(err)
	}
	if profile.UserID != "42" || profile.Username != "alice" || profile.Balance != "2.46" || profile.Metadata["quota_per_unit"] != "500000" || profile.UsedQuota != 400000 {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	session99 := testSession(server.URL, provider.Credentials{"access_token": []byte("pat-secret")})
	session99.Account.Config.UserID = "99"
	_, err = p.GetProfile(context.Background(), session99)
	if err == nil || !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("expected identity mismatch, got %v", err)
	}
}

func TestProfileAcceptsJSONEncodedSettingString(t *testing.T) {
	today := time.Now().In(mustTimezone(t, "Asia/Shanghai")).Format("2006-01-02")
	encodedSetting := fmt.Sprintf(`{"allowance_date":"%s"}`, today)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/self" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, envelopeJSON(map[string]any{
			"id": 42, "username": "alice", "quota": 1230000, "used_quota": 400000,
			"last_login_time": time.Now().Unix(), "setting": encodedSetting,
		}))
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{
		"access_token": []byte("pat-secret"),
	})
	session.Account.Config.UserID = "42"
	session.Account.CheckInMode = "login"
	session.Account.Timezone = "Asia/Shanghai"
	profile, err := p.GetProfile(context.Background(), session)
	if err != nil {
		t.Fatalf("encoded setting string must not invalidate the profile: %v", err)
	}
	if profile.UserID != "42" || profile.Username != "alice" {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	result, err := p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Message != "already checked in today" {
		t.Fatalf("same-day allowance from encoded setting should be detected: result=%+v err=%v", result, err)
	}
}

func TestProfileAcceptsEmptySettingString(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/self" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, envelopeJSON(map[string]any{"id": 7, "username": "bob", "quota": 10, "used_quota": 2, "setting": ""}))
	}))
	defer server.Close()
	p := New(server.Client())
	session7 := testSession(server.URL, provider.Credentials{
		"access_token": []byte("pat-secret"),
	})
	session7.Account.Config.UserID = "7"
	profile, err := p.GetProfile(context.Background(), session7)
	if err != nil {
		t.Fatalf("empty setting string must not invalidate the profile: %v", err)
	}
	if profile.UserID != "7" || profile.Username != "bob" {
		t.Fatalf("unexpected profile: %+v", profile)
	}
}

func TestStandardCheckInChecksBeforePosting(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/user/") && r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("missing bearer token on %s", r.URL.Path)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_enabled": true, "quota_per_unit": 500000}))
		case r.Method == http.MethodGet && r.URL.Path == "/api/user/self":
			quota := int64(1000000)
			if posts > 0 {
				quota = 1500000
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 5, "username": "u", "quota": quota, "used_quota": 0}))
		case r.Method == http.MethodGet && r.URL.Path == "/api/user/checkin":
			fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": posts > 0}}))
		case r.Method == http.MethodPost && r.URL.Path == "/api/user/checkin":
			posts++
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_date": time.Now().Format("2006-01-02"), "quota_awarded": int64(500000)}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.UserID = "5"
	session.Account.CheckInMode = "api"
	result, err := p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Outcome != provider.CheckInOutcomeSucceeded || posts != 1 || result.Reward != "$1.00" || result.QuotaBefore == nil || *result.QuotaBefore != 1000000 {
		t.Fatalf("first check-in: result=%+v posts=%d err=%v", result, posts, err)
	}
	result, err = p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || posts != 1 || !strings.Contains(result.Message, "already") {
		t.Fatalf("duplicate check-in should be avoided: result=%+v posts=%d err=%v", result, posts, err)
	}
}

func TestRefreshCookieRotatesSession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/auth/refresh" {
			http.NotFound(w, r)
			return
		}
		if !strings.Contains(r.Header.Get("Cookie"), "new_api_refresh=old.sid") || r.Header.Get("Origin") != "http://"+r.Host {
			t.Errorf("refresh headers incorrect: %v", r.Header)
		}
		http.SetCookie(w, &http.Cookie{Name: "new_api_refresh", Value: "new.sid2", Path: "/", MaxAge: 3600})
		fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": "new-access", "session": map[string]any{"sid": "new", "expires_at": time.Now().Add(time.Hour).Unix()}, "access_expires_at": time.Now().Add(time.Hour).Unix(), "user": map[string]any{"id": 7, "username": "bob"}}))
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"refresh_cookie": []byte("old.sid")})
	rotated, err := p.Refresh(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if string(rotated["access_token"]) != "new-access" || string(rotated["refresh_cookie"]) != "new.sid2" || session.Runtime.UpstreamUserID != "7" {
		t.Fatalf("unexpected rotated credentials: %#v runtime=%+v", rotated, session.Runtime)
	}
}

func TestPasswordLoginUsesV2Envelope(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	sawLogin := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login/encryption-key":
			fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "kid": "kid-7", "public_key": publicPEM}))
		case "/api/user/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["username"] != "alice" || body["encryption_key_id"] != "kid-7" || body["password"] != "" {
				t.Errorf("wrong v2 fields: %+v", body)
			}
			plain, err := decryptV2(key, body["password_encrypted"], "kid-7")
			if err != nil || plain != "strong-password" {
				t.Errorf("failed to decrypt v2 password: %q %v", plain, err)
			}
			sawLogin = true
			http.SetCookie(w, &http.Cookie{Name: "new_api_refresh", Value: "sid.refresh", MaxAge: 3600})
			fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": "access", "access_expires_at": time.Now().Add(time.Hour).Unix(), "session": map[string]any{"sid": "sid", "expires_at": time.Now().Add(time.Hour).Unix()}, "user": map[string]any{"id": 9, "username": "alice"}}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	creds, upstreamUserID, err := p.passwordLogin(context.Background(), server.URL, "alice", "strong-password")
	if err != nil {
		t.Fatal(err)
	}
	if !sawLogin || string(creds["access_token"]) != "access" || string(creds["refresh_cookie"]) != "sid.refresh" || upstreamUserID != "9" {
		t.Fatalf("unexpected login creds: %+v upstreamUserID=%q", creds, upstreamUserID)
	}
}

func decryptV2(key *rsa.PrivateKey, value, kid string) (string, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 || parts[0] != "v2" {
		return "", errors.New("invalid v2 format")
	}
	wrapped, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, wrapped, []byte("password-v2"))
	if err != nil {
		return "", err
	}
	nonce, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte("password-v2:"+kid))
	return string(plain), err
}

func TestOAuthPostAndLegacyGetReplay(t *testing.T) {
	var siteURL string
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=original") {
			t.Errorf("provider session cookie absent: %q", r.Header.Get("Cookie"))
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated", Path: "/"})
		state := r.URL.Query().Get("state")
		http.Redirect(w, r, siteURL+"/oauth-return?code=oauth-code&state="+url.QueryEscape(state), http.StatusFound)
	}))
	defer providerServer.Close()
	postCalls, getCalls, callbackCalls := 0, 0, 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client-id"}))
		case "/api/oauth/state":
			if r.Method == http.MethodPost {
				postCalls++
				fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "state-123"}))
			} else {
				getCalls++
				fmt.Fprint(w, envelopeJSON("legacy-state"))
			}
		case "/api/oauth/github":
			callbackCalls++
			if r.URL.Query().Get("code") != "oauth-code" || r.URL.Query().Get("state") != "state-123" {
				t.Errorf("callback query is invalid: %s", r.URL.RawQuery)
			}
			http.SetCookie(w, &http.Cookie{Name: "new_api_refresh", Value: "sid.refresh", MaxAge: 3600})
			fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": "oauth-access", "access_expires_at": time.Now().Add(time.Hour).Unix(), "session": map[string]any{"sid": "sid", "expires_at": time.Now().Add(time.Hour).Unix()}, "user": map[string]any{"id": 11, "username": "oauth-user"}}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	siteURL = site.URL
	p := New(site.Client())
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: providerServer.URL + "/authorize", CookieDomain: "127.0.0.1"}
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("session=original")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	outcome, err := p.oauthLogin(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if postCalls != 1 || getCalls != 0 || callbackCalls != 1 || string(outcome.secrets["access_token"]) != "oauth-access" || !strings.Contains(string(outcome.secrets["oauth_cookie"]), "session=rotated") {
		t.Fatalf("unexpected OAuth result: calls %d/%d/%d outcome=%#v", postCalls, getCalls, callbackCalls, outcome)
	}
}

func TestOAuthStateLegacyGETFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fmt.Fprint(w, envelopeJSON("legacy-token"))
	}))
	defer server.Close()
	p := New(server.Client())
	value, err := p.oauthState(context.Background(), server.URL, "github", p.client.http)
	if err != nil || value != "legacy-token" {
		t.Fatalf("legacy state fallback failed: %q %v", value, err)
	}
}

func TestWAFChallengeAndRetryAfter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html>cf-chl challenge-platform</html>")
	}))
	defer server.Close()
	p := New(server.Client())
	_, err := p.Probe(context.Background(), server.URL)
	var challenge *ChallengeError
	if !errors.Is(err, ErrChallengeRequired) || !errors.As(err, &challenge) || challenge.Challenge.Type != provider.ChallengeWAF {
		t.Fatalf("expected structured challenge, got %v", err)
	}
	response := &http.Response{Header: http.Header{"Retry-After": []string{"17"}}}
	if got := retryAfter(response); got != 17*time.Second {
		t.Fatalf("Retry-After parsed as %s", got)
	}
}

func TestUsageStatsAndModels(t *testing.T) {
	created := time.Now().Add(-10 * time.Minute).Unix()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 42, "username": "alice", "quota": 100, "used_quota": 10}))
		case "/api/user/models":
			fmt.Fprint(w, envelopeJSON([]string{"model-a", "model-b", "model-a"}))
		case "/api/log/self":
			logType, _ := strconv.Atoi(r.URL.Query().Get("type"))
			if logType == 2 {
				fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{map[string]any{"type": 2, "created_at": created, "prompt_tokens": 12, "completion_tokens": 8, "quota": 4}}, "total": 1}))
			} else {
				fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{}, "total": 0}))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.UserID = "42"
	models, err := p.GetModels(context.Background(), session)
	if err != nil || len(models) != 2 {
		t.Fatalf("models %v %v", models, err)
	}
	stats, err := p.GetUsageStats(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Last24Hours.Requests != 1 || stats.Last30Days.Tokens != 20 || len(stats.Health24Hours) != 48 {
		t.Fatalf("unexpected usage stats: %+v", stats)
	}
}

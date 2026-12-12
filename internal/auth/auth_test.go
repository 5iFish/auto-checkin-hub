package auth

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoginIssuesVerifiableSessionAndRejectsInvalidCredentials(t *testing.T) {
	a, err := New(Config{
		AdminToken:    "admin-token",
		AdminPassword: "correct horse battery staple",
		SessionKey:    bytes.Repeat([]byte{9}, 32),
		SessionTTL:    time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, login := range []struct{ token, password string }{
		{token: "admin-token"},
		{password: "correct horse battery staple"},
	} {
		session, err := a.Login(login.token, login.password)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(session, "admin-token") {
			t.Fatal("session token contains the admin token")
		}
		if subject, err := a.Verify(session); err != nil || subject != "admin" {
			t.Fatalf("verify session: subject=%q err=%v", subject, err)
		}
	}
	if _, err := a.Login("wrong", "wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected invalid credentials to be rejected, got %v", err)
	}
}

func TestSessionExpirationAndSignatureTampering(t *testing.T) {
	a, err := New(Config{AdminPassword: "secret", SessionKey: bytes.Repeat([]byte{1}, 32), SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	token, err := a.Login("", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Verify(token); err != nil {
		t.Fatalf("fresh session rejected: %v", err)
	}
	tampered := token + "x"
	if _, err := a.Verify(tampered); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected signature tampering rejection, got %v", err)
	}
	now = now.Add(time.Minute)
	if _, err := a.Verify(token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected expired session rejection, got %v", err)
	}
}

func TestMiddlewareRequiresAuthorizationHeader(t *testing.T) {
	a, err := New(Config{AdminToken: "admin-token", SessionKey: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := Principal(r)
		if !ok || principal != "admin" {
			t.Errorf("principal missing: %q %t", principal, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name   string
		header string
		want   int
	}{
		{name: "missing", want: http.StatusUnauthorized},
		{name: "query secret rejected", want: http.StatusUnauthorized},
		{name: "bearer token accepted", header: "Bearer admin-token", want: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/private", nil)
			if test.name == "query secret rejected" {
				r = httptest.NewRequest(http.MethodGet, "/private?token=admin-token", nil)
			}
			if test.header != "" {
				r.Header.Set("Authorization", test.header)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != test.want {
				t.Fatalf("got status %d, want %d", w.Code, test.want)
			}
		})
	}
}

func TestNewRequiresCredentialsAndSigningKey(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrCredentialsUnset) {
		t.Fatalf("expected unset credentials error, got %v", err)
	}
	if _, err := New(Config{AdminToken: "token", SessionKey: []byte("short")}); err == nil {
		t.Fatal("expected short signing key to be rejected")
	}
}

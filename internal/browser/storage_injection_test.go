package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

func TestNormalizeStorageInjectionValidation(t *testing.T) {
	allowed := []string{"https://site.example"}
	tests := []struct {
		name string
		opts OpenOptions
		fail bool
	}{
		{
			name: "valid local and session",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: "auth_token", Value: "jwt"}},
				SessionStorage:     []StorageValue{{Key: "gy_tok", Value: "session-jwt"}},
			},
		},
		{
			name: "origin outside allowlist",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://evil.example",
				LocalStorage:       []StorageValue{{Key: "auth_token", Value: "jwt"}},
			},
			fail: true,
		},
		{
			name: "missing origin",
			opts: OpenOptions{
				AllowedOrigins: allowed,
				LocalStorage:   []StorageValue{{Key: "auth_token", Value: "jwt"}},
			},
			fail: true,
		},
		{
			name: "empty key",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: " ", Value: "jwt"}},
			},
			fail: true,
		},
		{
			name: "control rune in key",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: "auth\ntoken", Value: "jwt"}},
			},
			fail: true,
		},
		{
			name: "empty value",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: "auth_token", Value: ""}},
			},
			fail: true,
		},
		{
			name: "control rune in value",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: "auth_token", Value: "bad\nvalue"}},
			},
			fail: true,
		},
		{
			name: "value too large",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       []StorageValue{{Key: "auth_token", Value: strings.Repeat("x", maxStorageInjectionValue+1)}},
			},
			fail: true,
		},
		{
			name: "too many entries",
			opts: OpenOptions{
				AllowedOrigins:     allowed,
				LocalStorageOrigin: "https://site.example",
				LocalStorage:       makeStorageValues(maxStorageInjectionEntries + 1),
			},
			fail: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := normalizeStorageInjection(tc.opts)
			if (err != nil) != tc.fail {
				t.Fatalf("normalizeStorageInjection error = %v, want fail=%t", err, tc.fail)
			}
		})
	}
}

func TestNormalizeStorageInjectionDeduplicatesPerStorage(t *testing.T) {
	plan, err := normalizeStorageInjection(OpenOptions{
		AllowedOrigins:     []string{"https://site.example"},
		LocalStorageOrigin: "https://site.example",
		LocalStorage: []StorageValue{
			{Key: "auth_token", Value: "first"},
			{Key: " auth_token ", Value: "second"},
		},
		SessionStorage: []StorageValue{
			{Key: "auth_token", Value: "session"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.local) != 1 || plan.local[0].Value != "first" {
		t.Fatalf("local storage was not deduplicated: %+v", plan.local)
	}
	if len(plan.session) != 1 || plan.session[0].Value != "session" {
		t.Fatalf("session storage was not kept separately: %+v", plan.session)
	}
}

func makeStorageValues(count int) []StorageValue {
	values := make([]StorageValue, count)
	for i := range values {
		values[i] = StorageValue{Key: fmt.Sprintf("key_%d", i), Value: "value"}
	}
	return values
}

func TestRodStorageInjectionBeforePageScriptsAndRemovedAfterLoad(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	var thirdParty *httptest.Server
	var site *httptest.Server
	thirdParty = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><script>window.seen = JSON.stringify({local: localStorage.getItem("auth_token"), session: sessionStorage.getItem("gy_tok")});</script></body></html>`)
	}))
	defer thirdParty.Close()
	site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/boot":
			fmt.Fprintf(w, `<html><body><script>window.bootSeen = JSON.stringify({local: localStorage.getItem("auth_token"), user: localStorage.getItem("auth_user"), session: sessionStorage.getItem("gy_tok")}); setTimeout(() => localStorage.setItem("auth_token", "rotated-by-site"), 20);</script></body></html>`)
		case "/oauth":
			http.Redirect(w, r, thirdParty.URL+"/callback", http.StatusFound)
		case "/after":
			fmt.Fprint(w, `<html><body><script>window.seenBeforeWrite = localStorage.getItem("auth_token"); localStorage.setItem("auth_token", "site-updated");</script></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>ok</body></html>`)
		}
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	session, err := manager.Open(ctx, OpenOptions{
		AccountID:          91,
		ProfileKey:         "account:91",
		AllowedOrigins:     []string{site.URL, thirdParty.URL},
		LocalStorageOrigin: site.URL,
		LocalStorage: []StorageValue{
			{Key: "auth_token", Value: "injected-token"},
			{Key: "auth_user", Value: `{"id":42}`},
		},
		SessionStorage: []StorageValue{{Key: "gy_tok", Value: "injected-session-token"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	if err := session.Navigate(ctx, site.URL+"/boot"); err != nil {
		t.Fatal(err)
	}
	rodPage := testRodSession(session).page
	read := func(expression string) string {
		result, err := rodPage.Eval(expression)
		if err != nil {
			t.Fatal(err)
		}
		if result.Value.Nil() {
			return ""
		}
		return result.Value.Str()
	}
	var bootSeen map[string]string
	if err := json.Unmarshal([]byte(read(`() => window.bootSeen`)), &bootSeen); err != nil {
		t.Fatalf("page boot snapshot is invalid: %v", err)
	}
	if bootSeen["local"] != "injected-token" || bootSeen["user"] != `{"id":42}` || bootSeen["session"] != "injected-session-token" {
		t.Fatalf("page scripts did not see injected values: %+v", bootSeen)
	}
	time.Sleep(50 * time.Millisecond)
	if got := read(`() => localStorage.getItem("auth_token")`); got != "rotated-by-site" {
		t.Fatalf("site token update was overwritten after load: %q", got)
	}
	if err := session.Navigate(ctx, site.URL+"/after"); err != nil {
		t.Fatal(err)
	}
	if got := read(`() => window.seenBeforeWrite`); got != "rotated-by-site" {
		t.Fatalf("injection script reran on a later target navigation: %q", got)
	}
	if got := read(`() => localStorage.getItem("auth_token")`); got != "site-updated" {
		t.Fatalf("injection script was not removed after first load: %q", got)
	}
	if got := read(`() => localStorage.getItem("auth_user")`); got != `{"id":42}` {
		t.Fatalf("expected first-load injection to persist until site changes it: %q", got)
	}
}

func TestRodStorageInjectionDoesNotRunOnThirdPartyOrigin(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	var thirdParty *httptest.Server
	var site *httptest.Server
	thirdParty = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>idp</body></html>`)
	}))
	defer thirdParty.Close()
	site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>site</body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	session, err := manager.Open(ctx, OpenOptions{
		ProfileKey:         "third-party-isolation",
		AllowedOrigins:     []string{site.URL, thirdParty.URL},
		LocalStorageOrigin: site.URL,
		LocalStorage:       []StorageValue{{Key: "auth_token", Value: "site-only"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, thirdParty.URL); err != nil {
		t.Fatal(err)
	}
	page := testRodSession(session).page
	read := func() string {
		result, err := page.Eval(`() => localStorage.getItem("auth_token")`)
		if err != nil {
			t.Fatal(err)
		}
		if result.Value.Nil() {
			return ""
		}
		return result.Value.Str()
	}
	if got := read(); got != "" {
		t.Fatalf("storage was injected on third-party origin: %q", got)
	}
	if testRodSession(session).storageInjection == nil {
		t.Fatal("injection script was discarded before reaching target origin")
	}
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "site-only" {
		t.Fatalf("storage was not injected after returning to target origin: %q", got)
	}
}

func TestReadSessionTokenPrefersSessionStorageThenFallsBack(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>token</body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	session, err := manager.Open(ctx, OpenOptions{
		ProfileKey:     "token-read",
		AllowedOrigins: []string{site.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	rod := testRodSession(session)
	goal := Goal{SessionStorageTokenKey: "gy_tok", SessionTokenKey: "auth_token"}
	if _, err := rod.page.Eval(`() => {
		localStorage.setItem("auth_token", "local-token");
		sessionStorage.setItem("gy_tok", "session-token");
	}`); err != nil {
		t.Fatal(err)
	}
	if got := rod.readSessionTokenLocked(ctx, goal); got != "session-token" {
		t.Fatalf("expected sessionStorage token, got %q", got)
	}
	if _, err := rod.page.Eval(`() => sessionStorage.removeItem("gy_tok")`); err != nil {
		t.Fatal(err)
	}
	if got := rod.readSessionTokenLocked(ctx, goal); got != "local-token" {
		t.Fatalf("expected localStorage fallback, got %q", got)
	}
}

func TestPersistentStorageInjectionRearmsWithUpdatedToken(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><script>window.seen = localStorage.getItem("auth_token") || "";</script></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true, AutoResidentAccountIDs: []int64{92}})
	defer manager.Close()
	open := func(token string) Session {
		session, err := manager.Open(ctx, OpenOptions{
			AccountID:          92,
			ProfileKey:         "account:92",
			AllowedOrigins:     []string{site.URL},
			LocalStorageOrigin: site.URL,
			LocalStorage:       []StorageValue{{Key: "auth_token", Value: token}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}

	first := open("token-one")
	if err := first.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	read := func(session Session) string {
		result, err := testRodSession(session).page.Eval(`() => window.seen || ""`)
		if err != nil {
			t.Fatal(err)
		}
		if result.Value.Nil() {
			return ""
		}
		return result.Value.Str()
	}
	if got := read(first); got != "token-one" {
		t.Fatalf("first injection token = %q", got)
	}
	if err := first.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := open("token-two")
	defer second.Close()
	if testRodSession(second) != testRodSession(first) {
		t.Fatal("persistent session was not reused")
	}
	if err := second.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	if got := read(second); got != "token-two" {
		t.Fatalf("rearmed injection token = %q", got)
	}
}

func TestRodSerialStorageInjectionIsolatesAccounts(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>pooled</body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	options := func(accountID int64, token string) OpenOptions {
		return OpenOptions{
			AccountID:          accountID,
			ProfileKey:         fmt.Sprintf("account:%d", accountID),
			AllowedOrigins:     []string{site.URL},
			LocalStorageOrigin: site.URL,
			LocalStorage:       []StorageValue{{Key: "auth_token", Value: token}},
		}
	}
	first, err := manager.Open(ctx, options(81, "token-for-81"))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	// Production permits a single live browser, including normal sessions.
	if concurrent, err := manager.Open(ctx, options(82, "token-for-82")); err == nil {
		concurrent.Close()
		t.Fatal("a second browser opened while the first account was active")
	} else if !strings.Contains(err.Error(), "当前浏览器会话正在使用") {
		t.Fatal(err)
	}
	readToken := func(session Session) string {
		result, err := testRodSession(session).page.Eval(`() => localStorage.getItem("auth_token")`)
		if err != nil {
			t.Fatal(err)
		}
		if result.Value.Nil() {
			return ""
		}
		return result.Value.Str()
	}
	if got := readToken(first); got != "token-for-81" {
		t.Fatalf("first account token = %q", got)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := manager.Open(ctx, options(82, "token-for-82"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	if got := readToken(second); got != "token-for-82" {
		t.Fatalf("second account token leaked across contexts: %q", got)
	}
}

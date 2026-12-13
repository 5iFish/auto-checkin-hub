package solver

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestAccountResolverIsolationAndCAS(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{9}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, _ := s.CreateAccount(ctx, "one", "newapi", "https://site.example")
	s.PutCredential(ctx, id, "cookie", []byte("session=old"), 0)
	resolver := StoreResolver(s)
	request := provider.ChallengeRequest{AccountID: id, Site: provider.SiteNewAPI, Type: provider.ChallengeWAF, URL: "https://site.example"}
	a, err := resolver(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.ProfileKey, "1") || len(a.Cookies) != 1 {
		t.Fatal("missing identity or cookie")
	}
	bad := request
	bad.URL = "https://untrusted.example"
	if _, err := resolver(ctx, bad); err == nil {
		t.Fatal("untrusted URL accepted")
	}
	bad = request
	bad.AccountID = 0
	if _, err := resolver(ctx, bad); err == nil {
		t.Fatal("anonymous account accepted")
	}
	result := Result{Cookies: []browser.Cookie{{Name: "session", Value: "new", Domain: "site.example", Path: "/"}, {Name: "restricted", Value: "path-secret", Domain: "site.example", Path: "/private"}, {Name: "oauth", Value: "idp-only", Domain: "untrusted.example", Path: "/"}}}
	if err := StorePersister(s)(ctx, a, result); err != nil {
		t.Fatal(err)
	}
	cookie, _ := s.GetCredential(ctx, id, "cookie")
	if string(cookie.Value) != "session=new" {
		t.Fatalf("path/domain scope leaked: %s", cookie.Value)
	}
	if err := StorePersister(s)(ctx, a, result); !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("stale CAS accepted: %v", err)
	}
	jar, _ := s.GetCredential(ctx, id, "browser_cookies")
	if !bytes.Contains(jar.Value, []byte("path-secret")) || bytes.Contains(jar.Value, []byte("idp-only")) {
		t.Fatal("cookie jar not scoped")
	}
}

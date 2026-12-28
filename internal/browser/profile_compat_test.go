package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func TestParseChromiumMajorVersion(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"149.0.7827.53", 149},
		{"Chromium 146.0.7680.177\n", 146},
		{"Google Chrome 146.0.7680.177.5", 146},
		{"CloakBrowser 146.0.7680.177.5", 146},
		{"", 0},
		{"unknown binary", 0},
	}
	for _, tc := range cases {
		if got := parseChromiumMajorVersion(tc.raw); got != tc.want {
			t.Fatalf("parseChromiumMajorVersion(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestGuardProfileVersionDowngrade(t *testing.T) {
	fixedNow := func() time.Time {
		return time.Date(2026, 12, 28, 3, 4, 5, 0, time.UTC)
	}

	t.Run("missing Last Version is no-op", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "acct-1")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		backup, err := guardProfileVersionDowngrade(dir, 146, fixedNow)
		if err != nil || backup != "" {
			t.Fatalf("expected no-op, got backup=%q err=%v", backup, err)
		}
	})

	t.Run("same major or upgrade is no-op", func(t *testing.T) {
		for _, prev := range []string{"146.0.7680.177", "145.0.7000.1"} {
			dir := filepath.Join(t.TempDir(), "acct-same-"+prev)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, chromiumLastVersionFile), []byte(prev), 0600); err != nil {
				t.Fatal(err)
			}
			backup, err := guardProfileVersionDowngrade(dir, 146, fixedNow)
			if err != nil || backup != "" {
				t.Fatalf("prev=%q expected no-op, got backup=%q err=%v", prev, backup, err)
			}
		}
	})

	t.Run("downgrade 149 to 146 archives and recreates clean 0700 dir", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "acct-149")
		if err := os.MkdirAll(filepath.Join(dir, "Default"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, chromiumLastVersionFile), []byte("149.0.7827.53"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Default", "Preferences"), []byte(`{"v":149}`), 0600); err != nil {
			t.Fatal(err)
		}

		backup, err := guardProfileVersionDowngrade(dir, 146, fixedNow)
		if err != nil {
			t.Fatalf("downgrade archive failed: %v", err)
		}
		wantBackup := filepath.Join(root, "acct-149.bak-v149-20261228-030405")
		if backup != wantBackup {
			t.Fatalf("backup = %q, want %q", backup, wantBackup)
		}
		// Archived directory retains old Chromium 149 artifacts.
		archivedPref, err := os.ReadFile(filepath.Join(backup, "Default", "Preferences"))
		if err != nil || string(archivedPref) != `{"v":149}` {
			t.Fatalf("archived preferences missing or corrupt: %q err=%v", string(archivedPref), err)
		}
		// Active profile directory is freshly recreated, empty, and 0700.
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("recreated profile missing: %v", err)
		}
		if got := info.Mode().Perm(); got != 0700 {
			t.Fatalf("recreated profile mode = %04o, want 0700", got)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected clean empty profile dir, found %d entries", len(entries))
		}

		// Second downgrade within the same timestamp uses a unique backup suffix.
		if err := os.WriteFile(filepath.Join(dir, chromiumLastVersionFile), []byte("149.1.0.0"), 0600); err != nil {
			t.Fatal(err)
		}
		backup2, err := guardProfileVersionDowngrade(dir, 146, fixedNow)
		if err != nil {
			t.Fatalf("second downgrade archive failed: %v", err)
		}
		if backup2 == backup || !strings.HasPrefix(backup2, wantBackup+"-") {
			t.Fatalf("expected unique backup suffix, got %q", backup2)
		}
	})
}

func TestProfileVersionDowngradeMigratesViaResidentState(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("Chromium/CloakBrowser binary unavailable")
	}
	currentMajor := detectBinaryMajorVersion(t.Context(), bin)
	if currentMajor <= 0 {
		t.Skip("unable to detect Chromium major version")
	}

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body>downgrade migration ok</body></html>`)
	}))
	defer site.Close()

	savedState, err := json.Marshal(residentBrowserState{
		Cookies: []*proto.NetworkCookie{{
			Name:     "session_mig",
			Value:    "vault-restored-cookie",
			Domain:   "127.0.0.1",
			Path:     "/",
			HTTPOnly: true,
		}},
		Storages: []residentOriginStorage{{
			Origin:         site.URL,
			LocalStorage:   []residentStorageItem{{Key: "migrated_key", Value: "from-vault"}},
			SessionStorage: []residentStorageItem{{Key: "migrated_sess", Value: "from-vault-sess"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	manager := NewManager(Config{
		DataDir: dataDir,
		Binary:  bin,
		Stealth: true,
		LoadResidentState: func(accountID int64) ([]byte, error) {
			if accountID == 77 {
				return savedState, nil
			}
			return nil, nil
		},
	})
	profileDir, err := ProfilePath(dataDir, "account:downgrade-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(profileDir, "Default"), 0700); err != nil {
		t.Fatal(err)
	}
	higherMajor := currentMajor + 3
	if err := os.WriteFile(filepath.Join(profileDir, chromiumLastVersionFile), []byte(fmt.Sprintf("%d.0.7827.53", higherMajor)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Default", "LegacyMarker"), []byte("stale-higher-major"), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	sess, err := manager.Open(ctx, OpenOptions{
		AccountID:      77,
		ProfileKey:     "account:downgrade-test",
		AllowedOrigins: []string{site.URL},
	})
	if err != nil {
		t.Fatalf("Open after downgrade failed: %v", err)
	}
	defer sess.Close()

	// Verify old profile was archived to <profileDir>.bak-v<higherMajor>-*
	matches, err := filepath.Glob(fmt.Sprintf("%s.bak-v%d-*", profileDir, higherMajor))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 downgrade archive matching %s.bak-v%d-*, got %v (err=%v)", profileDir, higherMajor, matches, err)
	}
	if _, err := os.Stat(filepath.Join(matches[0], "Default", "LegacyMarker")); err != nil {
		t.Fatalf("archived profile missing legacy marker: %v", err)
	}

	// Verify ResidentState cookies + localStorage + sessionStorage were backfilled.
	if err := sess.Navigate(ctx, site.URL); err != nil {
		t.Fatal(err)
	}
	cookies, err := sess.Cookies(ctx, []string{site.URL})
	if err != nil {
		t.Fatal(err)
	}
	foundCookie := false
	for _, c := range cookies {
		if c.Name == "session_mig" && c.Value == "vault-restored-cookie" && c.HTTPOnly {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("expected vault cookie to be restored after downgrade, got %+v", cookies)
	}
	rs := testRodSession(sess)
	res, err := rs.page.Context(ctx).Eval(`() => ({ls: localStorage.getItem("migrated_key"), ss: sessionStorage.getItem("migrated_sess")})`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Value.Get("ls").Str() != "from-vault" || res.Value.Get("ss").Str() != "from-vault-sess" {
		t.Fatalf("expected vault storage restored after downgrade, got ls=%q ss=%q", res.Value.Get("ls").Str(), res.Value.Get("ss").Str())
	}
	t.Logf("downgrade %d->%d archived to %s and restored Vault cookies/localStorage/sessionStorage cleanly", higherMajor, currentMajor, filepath.Base(matches[0]))
}

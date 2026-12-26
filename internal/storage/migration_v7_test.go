package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func openRawSQLite(t *testing.T, dataDir string) *sql.DB {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join(dataDir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.ToSlash(abs)
	if runtime.GOOS == "windows" {
		p = "/" + p
	}
	dsn := (&url.URL{Scheme: "file", Path: p}).String() + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	return db
}

func seedLegacyV6Database(t *testing.T, dataDir string, vault *Vault) (acct1ID, acct2ID, acct3ID int64) {
	t.Helper()
	ctx := context.Background()
	db := openRawSQLite(t, dataDir)
	defer db.Close()

	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	migrations := []struct {
		version int
		stmts   []string
	}{
		{1, schemaV1},
		{2, schemaV2},
		{3, schemaV3},
		{4, schemaV4},
		{5, schemaV5},
		{6, schemaV6},
	}
	for _, m := range migrations {
		for _, stmt := range m.stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("seed v%d stmt failed: %v", m.version, err)
			}
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (?)`, m.version); err != nil {
			t.Fatal(err)
		}
	}

	insertAccount := func(name, siteType, baseURL, authMode, checkinMode string) int64 {
		res, err := db.ExecContext(ctx, `INSERT INTO accounts(name, site_type, base_url, enabled, auth_mode, checkin_mode, checkin_at, jitter_minutes, timezone)
			VALUES (?, ?, ?, 1, ?, ?, '09:00', 10, 'Asia/Shanghai')`, name, siteType, baseURL, authMode, checkinMode)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	insertRawCred := func(accountID int64, name string, value []byte) {
		aad := []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name))
		ct, err := vault.Encrypt(value, aad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO credentials(account_id, name, ciphertext, version) VALUES (?, ?, ?, 1)`, accountID, name, ct); err != nil {
			t.Fatal(err)
		}
	}

	insertResidentSetting := func(accountID int64, stateJSON []byte) {
		ct, err := vault.Encrypt(stateJSON, []byte(fmt.Sprintf("browser-resident-state:%d", accountID)))
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(ct)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO settings(key, value_json) VALUES (?, ?)`, fmt.Sprintf("browser.resident_state.%d", accountID), string(encoded)); err != nil {
			t.Fatal(err)
		}
	}

	// Account 1: full kitchen-sink production account with aliases, non-secret configs,
	// hidden keys, runtime state, ephemeral baselines, and settings resident state.
	acct1ID = insertAccount("prod-newapi", "newapi", "https://prod1.example.test", "token", "browser_action")
	insertRawCred(acct1ID, "pat", []byte("pat-secret-1"))
	insertRawCred(acct1ID, "token", []byte("token-fallback-ignored"))
	insertRawCred(acct1ID, "new_api_refresh", []byte("sid.refresh-1"))
	insertRawCred(acct1ID, "email", []byte("alice@example.test"))
	insertRawCred(acct1ID, "password", []byte("pw-secret-1"))
	insertRawCred(acct1ID, "totp_code", []byte("123456"))
	insertRawCred(acct1ID, "user_id", []byte("42"))
	insertRawCred(acct1ID, "oauth_provider", []byte("GitHub"))
	insertRawCred(acct1ID, "checkin_path", []byte("/api/legacy/welfare"))
	insertRawCred(acct1ID, "checkin_page_path", []byte("/welfare"))
	insertRawCred(acct1ID, "challenge_auto_verify", []byte("true"))
	insertRawCred(acct1ID, "checkin_response_success_key", []byte("ok"))
	insertRawCred(acct1ID, "challenge_success_selector", []byte(".challenge-passed"))
	insertRawCred(acct1ID, "checkin_already_selector", []byte(".already-signed"))
	insertRawCred(acct1ID, "challenge_selector", []byte(".cf-turnstile"))
	insertRawCred(acct1ID, "challenge_token_selector", []byte("input[name=cf]"))
	insertRawCred(acct1ID, "browser_token_storage_key", []byte("auth_token"))
	insertRawCred(acct1ID, "browser_session_token_storage_key", []byte("session_tok"))
	insertRawCred(acct1ID, "browser_user_storage_key", []byte("uid"))
	insertRawCred(acct1ID, "browser_user_json_storage_key", []byte("auth_user"))
	insertRawCred(acct1ID, "login_username_selector", []byte("input#user"))
	insertRawCred(acct1ID, "login_password_selector", []byte("input#pass"))
	insertRawCred(acct1ID, "login_otp_selector", []byte("input#otp"))
	insertRawCred(acct1ID, "login_submit_selector", []byte("button#go"))
	browserCookiesJSON, _ := json.Marshal([]provider.ChallengeCookie{
		{Name: "cf_clearance", Value: "cf-val", Domain: ".prod1.example.test", Path: "/", Secure: true, HTTPOnly: true},
	})
	insertRawCred(acct1ID, "browser_cookies", browserCookiesJSON)
	insertRawCred(acct1ID, "oauth_session", []byte(`{"AccountID":1,"Cookie":"session=oauth-1"}`))
	insertRawCred(acct1ID, "oauth_state", []byte("state-xyz"))
	insertRawCred(acct1ID, "oauth_site_cookie", []byte("site=cookie-1"))
	insertRawCred(acct1ID, "upstream_user_id", []byte("9901"))
	insertRawCred(acct1ID, "access_expires_at", []byte("1893456000"))
	insertRawCred(acct1ID, "last_checkin_date", []byte("2026-12-25T09:00:00Z"))
	insertRawCred(acct1ID, "last_checkin_path", []byte("/api/v1/checkin"))
	insertRawCred(acct1ID, "challenge_origin", []byte("https://prod1.example.test"))
	insertRawCred(acct1ID, "browser_action_baseline", []byte("500000"))
	insertRawCred(acct1ID, "browser_action_baseline_at", []byte("2026-12-25T08:59:00Z"))
	insertRawCred(acct1ID, "browser_action_quota_before", []byte("400000"))
	insertResidentSetting(acct1ID, []byte(`{"cookies":[{"name":"sid","value":"res-1","domain":"prod1.example.test","path":"/"}]}`))

	// Account 2: has explicit canonical secrets alongside aliases (canonical must win)
	// and explicit checkin_response_url + checkin_success_selector.
	acct2ID = insertAccount("prod-sub2api", "sub2api", "https://prod2.example.test", "password", "browser_action")
	insertRawCred(acct2ID, "access_token", []byte("canonical-token"))
	insertRawCred(acct2ID, "token", []byte("old-token-alias"))
	insertRawCred(acct2ID, "username", []byte("canonical-user"))
	insertRawCred(acct2ID, "email", []byte("old-email-alias"))
	insertRawCred(acct2ID, "refresh_cookie", []byte("canonical.refresh"))
	insertRawCred(acct2ID, "new_api_refresh", []byte("old.refresh"))
	insertRawCred(acct2ID, "checkin_path", []byte("/api/v1/checkin"))
	insertRawCred(acct2ID, "checkin_response_url", []byte("/api/v1/custom-claim"))
	insertRawCred(acct2ID, "checkin_success_selector", []byte(".explicit-done"))
	insertRawCred(acct2ID, "challenge_success_selector", []byte(".challenge-ok"))

	// Account 3: non-browser_action account with checkin_path (must NOT copy into verification.response_url).
	acct3ID = insertAccount("prod-api-only", "sub2api", "https://prod3.example.test", "token", "api")
	insertRawCred(acct3ID, "token", []byte("only-token-alias"))
	insertRawCred(acct3ID, "checkin_path", []byte("/api/v1/daily"))

	// Orphaned resident state for a deleted account ID 9999.
	insertResidentSetting(9999, []byte(`{"cookies":[]}`))

	return acct1ID, acct2ID, acct3ID
}

func TestMigrationV7SeparatesLegacyHubDBIdempotently(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	vault, err := NewVault(bytes.Repeat([]byte{0x7a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	acct1ID, acct2ID, acct3ID := seedLegacyV6Database(t, dataDir, vault)

	// First open triggers schemaV7 + MigrateLegacyAccountData.
	store, err := Open(dataDir, vault)
	if err != nil {
		t.Fatalf("first Open (migration) failed: %v", err)
	}

	verifyMigratedState := func(s *Store, stage string) {
		t.Helper()

		// 1. Verify credentials table contains ONLY canonical secrets across all accounts.
		rows, err := s.db.QueryContext(ctx, `SELECT account_id, name FROM credentials ORDER BY account_id, name`)
		if err != nil {
			t.Fatalf("%s: query credentials: %v", stage, err)
		}
		defer rows.Close()
		for rows.Next() {
			var aid int64
			var name string
			if err := rows.Scan(&aid, &name); err != nil {
				t.Fatal(err)
			}
			if !IsSecretKey(name) {
				t.Fatalf("%s: non-canonical key %q remained in credentials for account %d", stage, name, aid)
			}
		}

		// Account 1 secrets
		c1, err := s.ListCredentials(ctx, acct1ID)
		if err != nil {
			t.Fatal(err)
		}
		wantSecrets1 := map[string]string{
			"access_token":   "pat-secret-1",
			"refresh_cookie": "sid.refresh-1",
			"username":       "alice@example.test",
			"password":       "pw-secret-1",
		}
		if len(c1) != len(wantSecrets1) {
			t.Fatalf("%s: acct1 credentials keys=%v want=%v", stage, c1, wantSecrets1)
		}
		for k, want := range wantSecrets1 {
			if string(c1[k].Value) != want {
				t.Fatalf("%s: acct1 secret %s=%q want %q", stage, k, string(c1[k].Value), want)
			}
		}

		// Account 1 structured config
		a1, err := s.GetAccount(ctx, acct1ID)
		if err != nil {
			t.Fatal(err)
		}
		wantCfg1 := AccountConfig{
			UserID:        "42",
			OAuthProvider: "github",
			CheckIn: CheckInConfig{
				APIPath:  "/api/legacy/welfare",
				PagePath: "/welfare",
			},
			Verification: VerificationConfig{
				AutoVerify:               true,
				ResponseURL:              "/api/legacy/welfare", // copied from checkin_path because browser_action had empty checkin_response_url
				ResponseSuccessKey:       "ok",
				SuccessSelector:          "", // NOT inherited from challenge_success_selector
				AlreadySelector:          ".already-signed",
				ChallengeSelector:        ".cf-turnstile",
				ChallengeSuccessSelector: ".challenge-passed",
				ChallengeTokenSelector:   "input[name=cf]",
			},
			BrowserSPA: BrowserSPAConfig{
				LocalTokenKey:   "auth_token",
				SessionTokenKey: "session_tok",
				UserIDKey:       "uid",
				UserJSONKey:     "auth_user",
			},
			LoginSelectors: LoginSelectorsConfig{
				Username: "input#user",
				Password: "input#pass",
				OTP:      "input#otp",
				Submit:   "button#go",
			},
		}
		if !reflect.DeepEqual(a1.Config, wantCfg1) {
			t.Fatalf("%s: acct1 config mismatch:\ngot:  %+v\nwant: %+v", stage, a1.Config, wantCfg1)
		}

		// Account 1 runtime state
		rt1, rt1Ver, err := s.GetAccountRuntimeState(ctx, acct1ID)
		if err != nil || rt1Ver == 0 {
			t.Fatalf("%s: acct1 runtime state err=%v ver=%d", stage, err, rt1Ver)
		}
		if string(rt1.OAuthSession) != `{"AccountID":1,"Cookie":"session=oauth-1"}` ||
			rt1.OAuthState != "state-xyz" ||
			rt1.OAuthSiteCookie != "site=cookie-1" ||
			len(rt1.BrowserCookies) != 1 || rt1.BrowserCookies[0].Name != "cf_clearance" ||
			string(rt1.ResidentState) != `{"cookies":[{"name":"sid","value":"res-1","domain":"prod1.example.test","path":"/"}]}` ||
			rt1.UpstreamUserID != "9901" ||
			rt1.AccessExpiresAt != 1893456000 ||
			rt1.LastCheckInDate != "2026-12-25T09:00:00Z" ||
			rt1.LastCheckInPath != "/api/v1/checkin" ||
			rt1.ChallengeOrigin != "https://prod1.example.test" {
			t.Fatalf("%s: acct1 runtime state mismatch: %+v", stage, rt1)
		}

		// Account 2: canonical secrets won over aliases, explicit response_url & success_selector preserved.
		c2, err := s.ListCredentials(ctx, acct2ID)
		if err != nil {
			t.Fatal(err)
		}
		if string(c2["access_token"].Value) != "canonical-token" || string(c2["username"].Value) != "canonical-user" || string(c2["refresh_cookie"].Value) != "canonical.refresh" {
			t.Fatalf("%s: acct2 canonical secrets overwritten: %+v", stage, c2)
		}
		a2, err := s.GetAccount(ctx, acct2ID)
		if err != nil {
			t.Fatal(err)
		}
		if a2.Config.Verification.ResponseURL != "/api/v1/custom-claim" || a2.Config.Verification.SuccessSelector != ".explicit-done" || a2.Config.Verification.ChallengeSuccessSelector != ".challenge-ok" {
			t.Fatalf("%s: acct2 config mismatch: %+v", stage, a2.Config)
		}

		// Account 3: non-browser_action keeps checkin_path in CheckIn.APIPath, NOT Verification.ResponseURL.
		c3, err := s.ListCredentials(ctx, acct3ID)
		if err != nil {
			t.Fatal(err)
		}
		if string(c3["access_token"].Value) != "only-token-alias" {
			t.Fatalf("%s: acct3 token alias not migrated: %+v", stage, c3)
		}
		a3, err := s.GetAccount(ctx, acct3ID)
		if err != nil {
			t.Fatal(err)
		}
		if a3.Config.CheckIn.APIPath != "/api/v1/daily" || a3.Config.Verification.ResponseURL != "" {
			t.Fatalf("%s: acct3 api-only config mismatch: %+v", stage, a3.Config)
		}

		// Legacy settings["browser.resident_state.*"] must be completely removed.
		var leftover int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key LIKE 'browser.resident_state.%'`).Scan(&leftover); err != nil || leftover != 0 {
			t.Fatalf("%s: expected 0 leftover resident_state settings, got %d err=%v", stage, leftover, err)
		}
	}

	verifyMigratedState(store, "after first migration")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Second open must be completely idempotent.
	store2, err := Open(dataDir, vault)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	verifyMigratedState(store2, "after second idempotent open")

	// Simulate subsequent user edits (clearing response_url and auto_verify), then
	// reopen to verify migration never re-populates cleared user config.
	a1, err := store2.GetAccount(ctx, acct1ID)
	if err != nil {
		t.Fatal(err)
	}
	a1.Config.Verification.ResponseURL = ""
	a1.Config.Verification.AutoVerify = false
	if err := store2.UpdateAccount(ctx, acct1ID, AccountInput{
		Name: a1.Name, SiteType: a1.SiteType, BaseURL: a1.BaseURL, Enabled: a1.Enabled,
		AuthMode: a1.AuthMode, CheckInMode: a1.CheckInMode, CheckInAt: a1.CheckInAt,
		JitterMinutes: a1.JitterMinutes, Timezone: a1.Timezone, ProxyID: a1.ProxyID,
		Config: a1.Config,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store2.Close(); err != nil {
		t.Fatal(err)
	}

	store3, err := Open(dataDir, vault)
	if err != nil {
		t.Fatalf("third Open failed: %v", err)
	}
	defer store3.Close()
	a1After, err := store3.GetAccount(ctx, acct1ID)
	if err != nil {
		t.Fatal(err)
	}
	if a1After.Config.Verification.ResponseURL != "" || a1After.Config.Verification.AutoVerify {
		t.Fatalf("re-opening DB clobbered subsequent user edits: %+v", a1After.Config.Verification)
	}

	// Verify ClearAccountBrowserRuntimeState clears ResidentState & BrowserCookies
	// without touching auth_secrets, account_config, or non-browser runtime fields.
	if err := store3.ClearAccountBrowserRuntimeState(ctx, acct1ID); err != nil {
		t.Fatal(err)
	}
	rtCleared, _, err := store3.GetAccountRuntimeState(ctx, acct1ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rtCleared.ResidentState) != 0 || len(rtCleared.BrowserCookies) != 0 {
		t.Fatalf("expected browser runtime state cleared, got %+v", rtCleared)
	}
	if rtCleared.UpstreamUserID != "9901" || rtCleared.LastCheckInDate != "2026-12-25T09:00:00Z" || len(rtCleared.OAuthSession) == 0 {
		t.Fatalf("clearing browser runtime state must preserve non-browser runtime fields: %+v", rtCleared)
	}
	secAfterClear, err := store3.GetCredential(ctx, acct1ID, "access_token")
	if err != nil || string(secAfterClear.Value) != "pat-secret-1" {
		t.Fatalf("clearing browser runtime state must preserve auth_secrets: err=%v val=%q", err, string(secAfterClear.Value))
	}
	acctAfterClear, err := store3.GetAccount(ctx, acct1ID)
	if err != nil || acctAfterClear.Config.UserID != "42" || acctAfterClear.Config.BrowserSPA.LocalTokenKey != "auth_token" {
		t.Fatalf("clearing browser runtime state must preserve account_config: err=%v cfg=%+v", err, acctAfterClear.Config)
	}
}

func TestMigrationV6ToV7Production8AccountEndToEnd(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	vault, err := NewVault(bytes.Repeat([]byte{0x47}, 32))
	if err != nil {
		t.Fatal(err)
	}
	db := openRawSQLite(t, dataDir)

	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		v     int
		stmts []string
	}{
		{1, schemaV1}, {2, schemaV2}, {3, schemaV3}, {4, schemaV4}, {5, schemaV5}, {6, schemaV6},
	} {
		for _, stmt := range m.stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("seed v%d failed: %v", m.v, err)
			}
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (?)`, m.v); err != nil {
			t.Fatal(err)
		}
	}

	insertAcct := func(name, siteType, baseURL, authMode, checkinMode string) int64 {
		res, err := db.ExecContext(ctx, `INSERT INTO accounts(name, site_type, base_url, enabled, auth_mode, checkin_mode, checkin_at, jitter_minutes, timezone)
			VALUES (?, ?, ?, 1, ?, ?, '08:30', 15, 'Asia/Shanghai')`, name, siteType, baseURL, authMode, checkinMode)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	insertCred := func(aid int64, name, val string) {
		ct, err := vault.Encrypt([]byte(val), []byte(fmt.Sprintf("account:%d:credential:%s", aid, name)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO credentials(account_id, name, ciphertext, version) VALUES (?, ?, ?, 1)`, aid, name, ct); err != nil {
			t.Fatal(err)
		}
	}
	insertSetting := func(key, valJSON string) {
		if _, err := db.ExecContext(ctx, `INSERT INTO settings(key, value_json) VALUES (?, ?)`, key, valJSON); err != nil {
			t.Fatal(err)
		}
	}

	// 8 realistic production accounts spanning newapi/sub2api, auth modes, aliases, configs, runtime state, and baselines.
	a1 := insertAcct("acct1-newapi-pat", "newapi", "https://s1.example.test", "token", "api")
	insertCred(a1, "pat", "pat-value-1")
	insertCred(a1, "user_id", "101")

	a2 := insertAcct("acct2-newapi-cookie", "newapi", "https://s2.example.test", "cookie", "browser_action")
	insertCred(a2, "cookie", "session=s2")
	insertCred(a2, "new_api_refresh", "sid.refresh.2")
	insertCred(a2, "checkin_page_path", "/welfare")
	insertCred(a2, "challenge_auto_verify", "true")
	insertCred(a2, "browser_action_baseline", "100000")
	insertCred(a2, "browser_action_baseline_at", "2026-12-25T00:00:00Z")

	a3 := insertAcct("acct3-newapi-oauth", "newapi", "https://s3.example.test", "oauth", "browser_action")
	insertCred(a3, "oauth_cookie", "user_session=gh3")
	insertCred(a3, "oauth_provider", "GitHub")
	insertCred(a3, "oauth_site_cookie", "site=s3")
	insertCred(a3, "oauth_session", `{"AccountID":3,"Cookie":"site=s3"}`)
	insertCred(a3, "oauth_state", "state-3")

	a4 := insertAcct("acct4-newapi-pw", "newapi", "https://s4.example.test", "password", "login")
	insertCred(a4, "email", "u4@example.test")
	insertCred(a4, "password", "pw-4")
	insertCred(a4, "totp_secret", "JBSWY3DPEHPK3PXP")
	insertCred(a4, "login_username_selector", "#email")

	a5 := insertAcct("acct5-sub2api-token", "sub2api", "https://s5.example.test", "token", "api")
	insertCred(a5, "token", "sub-jwt-5")
	insertCred(a5, "checkin_path", "/api/v1/user/checkin")
	insertCred(a5, "upstream_user_id", "5001")
	insertCred(a5, "access_expires_at", "1893456000")

	a6 := insertAcct("acct6-sub2api-pw-spa", "sub2api", "https://s6.example.test", "password", "browser_action")
	insertCred(a6, "email", "u6@example.test")
	insertCred(a6, "password", "pw-6")
	insertCred(a6, "browser_token_storage_key", "auth_token")
	insertCred(a6, "browser_user_storage_key", "auth_uid")
	insertCred(a6, "checkin_response_url", "/api/v1/checkin")
	insertCred(a6, "browser_action_quota_before", "20000")

	a7 := insertAcct("acct7-newapi-cookie-login", "newapi", "https://s7.example.test", "cookie", "login")
	insertCred(a7, "refresh_cookie", "sid.refresh.7")
	insertCred(a7, "last_checkin_date", "2026-12-25")
	insertCred(a7, "last_checkin_path", "/api/user/self")

	a8 := insertAcct("acct8-sub2api-cookie", "sub2api", "https://s8.example.test", "cookie", "browser_action")
	insertCred(a8, "cookie", "sub=s8")
	insertCred(a8, "browser_cookies", `[{"name":"cf_clearance","value":"cf8","domain":".s8.example.test","path":"/","secure":true,"http_only":true}]`)
	insertCred(a8, "challenge_origin", "https://s8.example.test")

	// Legacy settings: schedule, dashboard_preferences with retain_redacted_screenshots, browser.resident_state.<id>
	insertSetting("schedule", `{"checkin_at":"08:15","jitter_minutes":20,"timezone":"Asia/Shanghai"}`)
	insertSetting("dashboard_preferences", `{"auto_refresh_seconds":60,"retain_redacted_screenshots":true}`)
	residentCT, err := vault.Encrypt([]byte(`{"cookies":[{"name":"sid","value":"res-2","domain":"s2.example.test","path":"/"}]}`), []byte(fmt.Sprintf("browser-resident-state:%d", a2)))
	if err != nil {
		t.Fatal(err)
	}
	residentJSON, err := json.Marshal(residentCT)
	if err != nil {
		t.Fatal(err)
	}
	insertSetting(fmt.Sprintf("browser.resident_state.%d", a2), string(residentJSON))

	// Legacy proxy with encrypted account_id bound to a3.
	proxyRes, err := db.ExecContext(ctx, `INSERT INTO proxies(name, proxy_url, auth_ciphertext, version) VALUES ('legacy-p1', 'http://127.0.0.1:7890', X'', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	proxyID, err := proxyRes.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	legacyProxyPlain, _ := json.Marshal(map[string]any{
		"username":      "puser",
		"password":      "ppass",
		"account_id":    a3,
		"enabled":       true,
		"healthy":       true,
		"failure_count": 0,
	})
	legacyProxyCT, err := vault.Encrypt(legacyProxyPlain, proxyAAD(proxyID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE proxies SET auth_ciphertext = ? WHERE id = ?`, legacyProxyCT, proxyID); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	verify := func(s *Store, stage string) {
		t.Helper()
		// All 8 accounts present.
		accts, err := s.ListAccounts(ctx)
		if err != nil || len(accts) != 8 {
			t.Fatalf("%s: expected 8 accounts, got len=%d err=%v", stage, len(accts), err)
		}
		// Zero non-canonical keys or ephemeral baseline keys in credentials.
		rows, err := s.db.QueryContext(ctx, `SELECT account_id, name FROM credentials`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var aid int64
			var name string
			if err := rows.Scan(&aid, &name); err != nil {
				t.Fatal(err)
			}
			if !IsSecretKey(name) {
				t.Fatalf("%s: unexpected non-secret key %q in credentials for account %d", stage, name, aid)
			}
		}

		// Spot-check secret canonicalization (zero credential loss across aliases).
		expectSecret := func(aid int64, key, want string) {
			rec, err := s.GetCredential(ctx, aid, key)
			if err != nil || string(rec.Value) != want {
				t.Fatalf("%s: account %d secret %s = %q (err=%v), want %q", stage, aid, key, string(rec.Value), err, want)
			}
		}
		expectSecret(a1, "access_token", "pat-value-1")
		expectSecret(a2, "cookie", "session=s2")
		expectSecret(a2, "refresh_cookie", "sid.refresh.2")
		expectSecret(a3, "oauth_cookie", "user_session=gh3")
		expectSecret(a4, "username", "u4@example.test")
		expectSecret(a4, "password", "pw-4")
		expectSecret(a4, "totp_secret", "JBSWY3DPEHPK3PXP")
		expectSecret(a5, "access_token", "sub-jwt-5")
		expectSecret(a6, "username", "u6@example.test")
		expectSecret(a6, "password", "pw-6")
		expectSecret(a7, "refresh_cookie", "sid.refresh.7")
		expectSecret(a8, "cookie", "sub=s8")

		// Check migrated configs & proxy binding.
		acct3, err := s.GetAccount(ctx, a3)
		if err != nil {
			t.Fatal(err)
		}
		if acct3.ProxyID != proxyID || acct3.Config.OAuthProvider != "github" {
			t.Fatalf("%s: acct3 migration mismatch: proxy_id=%d oauth=%q", stage, acct3.ProxyID, acct3.Config.OAuthProvider)
		}
		acct2, err := s.GetAccount(ctx, a2)
		if err != nil {
			t.Fatal(err)
		}
		if !acct2.Config.Verification.AutoVerify || acct2.Config.CheckIn.PagePath != "/welfare" {
			t.Fatalf("%s: acct2 config mismatch: %+v", stage, acct2.Config)
		}
		acct6, err := s.GetAccount(ctx, a6)
		if err != nil {
			t.Fatal(err)
		}
		if acct6.Config.BrowserSPA.LocalTokenKey != "auth_token" || acct6.Config.Verification.ResponseURL != "/api/v1/checkin" {
			t.Fatalf("%s: acct6 config mismatch: %+v", stage, acct6.Config)
		}

		// Check runtime states migrated cleanly.
		rt2, _, err := s.GetAccountRuntimeState(ctx, a2)
		if err != nil || !bytes.Contains(rt2.ResidentState, []byte("res-2")) {
			t.Fatalf("%s: acct2 resident state missing: err=%v rt=%+v", stage, err, rt2)
		}
		rt8, _, err := s.GetAccountRuntimeState(ctx, a8)
		if err != nil || len(rt8.BrowserCookies) != 1 || rt8.BrowserCookies[0].Value != "cf8" || rt8.ChallengeOrigin != "https://s8.example.test" {
			t.Fatalf("%s: acct8 runtime state mismatch: err=%v rt=%+v", stage, err, rt8)
		}

		// Check legacy settings: schedule preserved intact, dashboard_preferences split into evidence_preferences, resident_state migrated & deleted.
		var sched map[string]any
		if ok, err := s.GetSetting(ctx, "schedule", &sched); err != nil || !ok || sched["checkin_at"] != "08:15" || sched["timezone"] != "Asia/Shanghai" {
			t.Fatalf("%s: schedule setting should be preserved intact: ok=%t err=%v val=%+v", stage, ok, err, sched)
		}
		var evPref struct {
			RetainRedactedScreenshots bool `json:"retain_redacted_screenshots"`
		}
		if ok, err := s.GetSetting(ctx, "evidence_preferences", &evPref); err != nil || !ok || !evPref.RetainRedactedScreenshots {
			t.Fatalf("%s: evidence_preferences not migrated: ok=%t err=%v val=%+v", stage, ok, err, evPref)
		}
		var dashPref map[string]any
		if ok, err := s.GetSetting(ctx, "dashboard_preferences", &dashPref); err != nil || !ok {
			t.Fatalf("%s: dashboard_preferences missing: ok=%t err=%v", stage, ok, err)
		}
		if _, leaked := dashPref["retain_redacted_screenshots"]; leaked {
			t.Fatalf("%s: retain_redacted_screenshots should be stripped from dashboard_preferences: %+v", stage, dashPref)
		}
		var legacyResCount int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key LIKE 'browser.resident_state.%'`).Scan(&legacyResCount); err != nil || legacyResCount != 0 {
			t.Fatalf("%s: legacy resident_state settings remaining=%d err=%v", stage, legacyResCount, err)
		}
		// Check proxy encrypted payload stripped legacy account_id while preserving credentials.
		p, err := s.GetProxy(ctx, proxyID)
		if err != nil || p.Username != "puser" || p.Password != "ppass" {
			t.Fatalf("%s: proxy credentials lost: err=%v proxy=%+v", stage, err, p)
		}
	}

	store1, err := Open(dataDir, vault)
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}
	verify(store1, "after first v6->v7 upgrade")
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	store2, err := Open(dataDir, vault)
	if err != nil {
		t.Fatalf("second Open (idempotency check) failed: %v", err)
	}
	defer store2.Close()
	verify(store2, "after second idempotent open")
}

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// MigrateLegacyAccountData idempotently separates legacy mixed entries in the
// credentials table and settings["browser.resident_state.<id>"] into the three
// orthogonal domains:
//  1. credentials (canonical auth_secrets only, aliases merged & removed)
//  2. accounts.config_json (plaintext structured AccountConfig)
//  3. account_runtime_states (encrypted AccountRuntimeState)
//
// Ephemeral keys (browser_action_baseline*, auth_mode, checkin_mode,
// challenge_token, totp_code) are purged from persistent storage.
func (s *Store) MigrateLegacyAccountData(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy account data migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	type acctRow struct {
		id          int64
		checkinMode string
		configJSON  string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, checkin_mode, COALESCE(config_json, '{}') FROM accounts ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list accounts for migration: %w", err)
	}
	var accounts []acctRow
	for rows.Next() {
		var a acctRow
		if err := rows.Scan(&a.id, &a.checkinMode, &a.configJSON); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan account for migration: %w", err)
		}
		accounts = append(accounts, a)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	hasCredentialsTable, err := sqliteTableExistsTx(ctx, tx, "credentials")
	if err != nil {
		return fmt.Errorf("check credentials table: %w", err)
	}
	hasSettingsTable, err := sqliteTableExistsTx(ctx, tx, "settings")
	if err != nil {
		return fmt.Errorf("check settings table: %w", err)
	}
	if !hasCredentialsTable && !hasSettingsTable {
		return tx.Commit()
	}

	for _, acct := range accounts {
		if err := s.migrateSingleAccountTx(ctx, tx, acct.id, acct.checkinMode, acct.configJSON, hasCredentialsTable, hasSettingsTable); err != nil {
			return fmt.Errorf("migrate account %d: %w", acct.id, err)
		}
	}

	// Clean up any remaining browser.resident_state.<id> entries (including orphans
	// left behind by previously deleted accounts).
	if hasSettingsTable {
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key LIKE 'browser.resident_state.%'`); err != nil {
			return fmt.Errorf("cleanup legacy resident state settings: %w", err)
		}
	}

	return tx.Commit()
}

func sqliteTableExistsTx(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	var found string
	err := tx.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return found == name, nil
}

func (s *Store) migrateSingleAccountTx(ctx context.Context, tx *sql.Tx, accountID int64, checkinMode, rawConfigJSON string, hasCredentialsTable, hasSettingsTable bool) error {
	// 1. Read all raw credential rows for this account.
	type rawCred struct {
		name    string
		value   []byte
		version uint64
	}
	creds := make(map[string]rawCred)
	hasNonCanonicalCred := false
	if hasCredentialsTable {
		credRows, err := tx.QueryContext(ctx, `SELECT name, ciphertext, version FROM credentials WHERE account_id = ? ORDER BY name`, accountID)
		if err != nil {
			return fmt.Errorf("read credentials: %w", err)
		}
		for credRows.Next() {
			var name string
			var ciphertext []byte
			var version uint64
			if err := credRows.Scan(&name, &ciphertext, &version); err != nil {
				_ = credRows.Close()
				return fmt.Errorf("scan credential: %w", err)
			}
			plain, decErr := s.vault.Decrypt(ciphertext, []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name)))
			if decErr != nil {
				_ = credRows.Close()
				return fmt.Errorf("decrypt credential %q: %w", name, decErr)
			}
			creds[name] = rawCred{name: name, value: plain, version: version}
			if !IsSecretKey(name) {
				hasNonCanonicalCred = true
			}
		}
		if err := credRows.Err(); err != nil {
			_ = credRows.Close()
			return err
		}
		if err := credRows.Close(); err != nil {
			return err
		}
	}

	// 2. Check legacy settings["browser.resident_state.<id>"].
	residentSettingKey := fmt.Sprintf("browser.resident_state.%d", accountID)
	var residentSettingRaw string
	var hasResidentSetting bool
	if hasSettingsTable {
		err := tx.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, residentSettingKey).Scan(&residentSettingRaw)
		if err == nil {
			hasResidentSetting = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read legacy resident state setting: %w", err)
		}
	}

	// Fast-path idempotent no-op when nothing legacy remains for this account.
	if !hasNonCanonicalCred && !hasResidentSetting {
		return nil
	}

	// 3. Load current AccountConfig and AccountRuntimeState so existing values are
	// never clobbered on repeated runs.
	var cfg AccountConfig
	if trimmed := strings.TrimSpace(rawConfigJSON); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			return fmt.Errorf("decode existing config_json: %w", err)
		}
	}
	cfgDirty := false

	var rt AccountRuntimeState
	var rtVersion uint64
	var rtCiphertext []byte
	rtErr := tx.QueryRowContext(ctx, `SELECT ciphertext, version FROM account_runtime_states WHERE account_id = ?`, accountID).
		Scan(&rtCiphertext, &rtVersion)
	if rtErr != nil && !errors.Is(rtErr, sql.ErrNoRows) {
		return fmt.Errorf("read runtime state: %w", rtErr)
	}
	if rtErr == nil {
		plain, decErr := s.vault.Decrypt(rtCiphertext, runtimeStateAAD(accountID))
		if decErr != nil {
			return fmt.Errorf("decrypt runtime state: %w", decErr)
		}
		if len(plain) > 0 {
			if err := json.Unmarshal(plain, &rt); err != nil {
				return fmt.Errorf("decode runtime state: %w", err)
			}
		}
	}
	rtDirty := false

	// 4. Migrate legacy settings["browser.resident_state.<id>"] into rt.ResidentState.
	if hasResidentSetting {
		var encrypted []byte
		if json.Unmarshal([]byte(residentSettingRaw), &encrypted) == nil && len(encrypted) > 0 {
			plain, decErr := s.vault.Decrypt(encrypted, []byte(fmt.Sprintf("browser-resident-state:%d", accountID)))
			if decErr != nil {
				return fmt.Errorf("decrypt legacy resident state setting: %w", decErr)
			}
			if len(rt.ResidentState) == 0 && len(plain) > 0 && json.Valid(plain) {
				rt.ResidentState = json.RawMessage(append([]byte(nil), plain...))
				rtDirty = true
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, residentSettingKey); err != nil {
			return fmt.Errorf("delete legacy resident state setting: %w", err)
		}
	}

	// Helper to upsert a canonical secret when the canonical key is currently empty.
	upsertCanonicalSecret := func(canonical string, value []byte) error {
		if len(value) == 0 {
			return nil
		}
		existing, exists := creds[canonical]
		if exists && len(existing.value) > 0 {
			return nil
		}
		ciphertext, encErr := s.vault.Encrypt(value, []byte(fmt.Sprintf("account:%d:credential:%s", accountID, canonical)))
		if encErr != nil {
			return encErr
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, `INSERT INTO credentials(account_id, name, ciphertext, version) VALUES (?, ?, ?, 1)`, accountID, canonical, ciphertext); err != nil {
				return err
			}
			creds[canonical] = rawCred{name: canonical, value: append([]byte(nil), value...), version: 1}
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE credentials SET ciphertext = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE account_id = ? AND name = ?`, ciphertext, accountID, canonical); err != nil {
				return err
			}
			creds[canonical] = rawCred{name: canonical, value: append([]byte(nil), value...), version: existing.version + 1}
		}
		return nil
	}

	// 5. Merge legacy secret aliases in priority order:
	//    access_token > pat > token
	//    refresh_cookie > new_api_refresh
	//    username > email
	if pat, ok := creds["pat"]; ok && len(strings.TrimSpace(string(pat.value))) > 0 {
		if err := upsertCanonicalSecret("access_token", pat.value); err != nil {
			return fmt.Errorf("migrate pat alias: %w", err)
		}
	}
	if tok, ok := creds["token"]; ok && len(strings.TrimSpace(string(tok.value))) > 0 {
		if err := upsertCanonicalSecret("access_token", tok.value); err != nil {
			return fmt.Errorf("migrate token alias: %w", err)
		}
	}
	if nar, ok := creds["new_api_refresh"]; ok && len(strings.TrimSpace(string(nar.value))) > 0 {
		if err := upsertCanonicalSecret("refresh_cookie", nar.value); err != nil {
			return fmt.Errorf("migrate new_api_refresh alias: %w", err)
		}
	}
	if email, ok := creds["email"]; ok && len(strings.TrimSpace(string(email.value))) > 0 {
		if err := upsertCanonicalSecret("username", email.value); err != nil {
			return fmt.Errorf("migrate email alias: %w", err)
		}
	}

	// 6. Migrate non-secret config keys from credentials into AccountConfig.
	credText := func(name string) (string, bool) {
		rec, ok := creds[name]
		if !ok {
			return "", false
		}
		return strings.TrimSpace(string(rec.value)), true
	}
	setConfigStr := func(dst *string, name string) {
		if val, ok := credText(name); ok && val != "" && *dst == "" {
			*dst = val
			cfgDirty = true
		}
	}

	setConfigStr(&cfg.UserID, "user_id")
	if val, ok := credText("oauth_provider"); ok && val != "" && cfg.OAuthProvider == "" {
		cfg.OAuthProvider = strings.ToLower(val)
		cfgDirty = true
	}
	setConfigStr(&cfg.CheckIn.APIPath, "checkin_path")
	setConfigStr(&cfg.CheckIn.PagePath, "checkin_page_path")
	if val, ok := credText("challenge_auto_verify"); ok && strings.EqualFold(val, "true") && !cfg.Verification.AutoVerify {
		cfg.Verification.AutoVerify = true
		cfgDirty = true
	}
	setConfigStr(&cfg.Verification.ResponseURL, "checkin_response_url")
	// Preserve legacy browser_action fallback: if checkin_response_url was unset
	// but checkin_path was configured on a browser_action account, copy it into
	// verification.response_url so decoupling does not regress existing accounts.
	if checkinMode == "browser_action" && cfg.Verification.ResponseURL == "" {
		if legacyPath, ok := credText("checkin_path"); ok && legacyPath != "" {
			cfg.Verification.ResponseURL = legacyPath
			cfgDirty = true
		}
	}
	setConfigStr(&cfg.Verification.ResponseSuccessKey, "checkin_response_success_key")
	setConfigStr(&cfg.Verification.SuccessSelector, "checkin_success_selector")
	setConfigStr(&cfg.Verification.AlreadySelector, "checkin_already_selector")
	setConfigStr(&cfg.Verification.ChallengeSelector, "challenge_selector")
	setConfigStr(&cfg.Verification.ChallengeSuccessSelector, "challenge_success_selector")
	setConfigStr(&cfg.Verification.ChallengeTokenSelector, "challenge_token_selector")
	setConfigStr(&cfg.BrowserSPA.LocalTokenKey, "browser_token_storage_key")
	setConfigStr(&cfg.BrowserSPA.SessionTokenKey, "browser_session_token_storage_key")
	setConfigStr(&cfg.BrowserSPA.UserIDKey, "browser_user_storage_key")
	setConfigStr(&cfg.BrowserSPA.UserJSONKey, "browser_user_json_storage_key")
	setConfigStr(&cfg.LoginSelectors.Username, "login_username_selector")
	setConfigStr(&cfg.LoginSelectors.Password, "login_password_selector")
	setConfigStr(&cfg.LoginSelectors.OTP, "login_otp_selector")
	setConfigStr(&cfg.LoginSelectors.Submit, "login_submit_selector")

	// 7. Migrate runtime state keys from credentials into AccountRuntimeState.
	if rec, ok := creds["oauth_session"]; ok && len(rec.value) > 0 && len(rt.OAuthSession) == 0 && json.Valid(rec.value) {
		rt.OAuthSession = json.RawMessage(append([]byte(nil), rec.value...))
		rtDirty = true
	}
	if val, ok := credText("oauth_state"); ok && val != "" && rt.OAuthState == "" {
		rt.OAuthState = val
		rtDirty = true
	}
	if val, ok := credText("oauth_site_cookie"); ok && val != "" && rt.OAuthSiteCookie == "" {
		rt.OAuthSiteCookie = val
		rtDirty = true
	}
	if rec, ok := creds["browser_cookies"]; ok && len(rec.value) > 0 && len(rt.BrowserCookies) == 0 {
		var parsed []provider.ChallengeCookie
		if json.Unmarshal(rec.value, &parsed) == nil && len(parsed) > 0 {
			rt.BrowserCookies = parsed
			rtDirty = true
		}
	}
	if val, ok := credText("upstream_user_id"); ok && val != "" && rt.UpstreamUserID == "" {
		rt.UpstreamUserID = val
		rtDirty = true
	}
	if val, ok := credText("access_expires_at"); ok && val != "" && rt.AccessExpiresAt == 0 {
		if parsed, parseErr := strconv.ParseInt(val, 10, 64); parseErr == nil && parsed > 0 {
			rt.AccessExpiresAt = parsed
			rtDirty = true
		}
	}
	if val, ok := credText("last_checkin_date"); ok && val != "" && rt.LastCheckInDate == "" {
		rt.LastCheckInDate = val
		rtDirty = true
	}
	if val, ok := credText("last_checkin_path"); ok && val != "" && rt.LastCheckInPath == "" {
		rt.LastCheckInPath = val
		rtDirty = true
	}
	if val, ok := credText("challenge_origin"); ok && val != "" && rt.ChallengeOrigin == "" {
		rt.ChallengeOrigin = val
		rtDirty = true
	}

	// 8. Persist AccountConfig and AccountRuntimeState if modified.
	if cfgDirty {
		encoded, err := json.Marshal(cfg.Normalize())
		if err != nil {
			return fmt.Errorf("encode migrated config_json: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE accounts SET config_json = ? WHERE id = ?`, string(encoded), accountID); err != nil {
			return fmt.Errorf("save migrated config_json: %w", err)
		}
	}
	if rtDirty {
		encoded, err := json.Marshal(rt)
		if err != nil {
			return fmt.Errorf("encode migrated runtime state: %w", err)
		}
		ciphertext, err := s.vault.Encrypt(encoded, runtimeStateAAD(accountID))
		if err != nil {
			return fmt.Errorf("encrypt migrated runtime state: %w", err)
		}
		if rtVersion == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO account_runtime_states(account_id, ciphertext, version) VALUES (?, ?, 1)`, accountID, ciphertext); err != nil {
				return fmt.Errorf("insert migrated runtime state: %w", err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE account_runtime_states SET ciphertext = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE account_id = ?`, ciphertext, accountID); err != nil {
				return fmt.Errorf("update migrated runtime state: %w", err)
			}
		}
	}

	// 9. Purge all non-canonical keys from credentials (aliases, configs, runtime,
	// ephemeral browser_action_baseline*, totp_code, etc.).
	for name := range creds {
		if IsSecretKey(name) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE account_id = ? AND name = ?`, accountID, name); err != nil {
			return fmt.Errorf("delete legacy credential %q: %w", name, err)
		}
	}
	return nil
}

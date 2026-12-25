package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schemaVersion = 7

var ErrVersionConflict = errors.New("stale credential version")

// Store owns the SQLite connection pool and the encryption vault.
type Store struct {
	db    *sql.DB
	vault *Vault
}

func Open(dataDir string, vault *Vault) (*Store, error) {
	if vault == nil {
		return nil, errors.New("storage requires an initialized vault")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	absolutePath, err := filepath.Abs(filepath.Join(dataDir, "hub.db"))
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	databasePath := filepath.ToSlash(absolutePath)
	if runtime.GOOS == "windows" {
		databasePath = "/" + databasePath
	}
	dsn := (&url.URL{Scheme: "file", Path: databasePath}).String() + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	// A single connection keeps per-connection SQLite pragmas predictable and
	// lets SQLite serialize writes while CAS updates remain atomic.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to SQLite database: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	store := &Store{db: db, vault: vault}
	if err := store.MigrateLegacySettings(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := store.MigrateLegacyProxyBindings(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := store.MigrateLegacyAccountData(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) DB() *sql.DB { return s.db }

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return fmt.Errorf("create migration ledger: %w", err)
	}
	type schemaMigration struct {
		version    int
		statements []string
		apply      func(context.Context, *sql.Tx) error
	}
	migrations := []schemaMigration{
		{version: 1, statements: schemaV1},
		{version: 2, statements: schemaV2},
		{version: 3, statements: schemaV3},
		{version: 4, statements: schemaV4},
		{version: 5, statements: schemaV5},
		{version: 6, statements: schemaV6, apply: migrateLegacyBrowserFalseSuccess},
		{version: 7, statements: schemaV7},
	}
	if len(migrations) == 0 || migrations[len(migrations)-1].version != schemaVersion {
		return errors.New("schema migration list does not match schemaVersion")
	}
	for _, migration := range migrations {
		var applied bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?)`, migration.version).Scan(&applied); err != nil {
			return fmt.Errorf("read migration ledger: %w", err)
		}
		if applied {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin schema migration %d: %w", migration.version, err)
		}
		for _, statement := range migration.statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("apply schema migration %d: %w", migration.version, err)
			}
		}
		if migration.apply != nil {
			if err := migration.apply(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("apply schema migration %d data repair: %w", migration.version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (?)`, migration.version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record schema migration %d: %w", migration.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit schema migration %d: %w", migration.version, err)
		}
	}
	return nil
}

var schemaV2 = []string{
	`ALTER TABLE accounts ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'token'`,
	`ALTER TABLE accounts ADD COLUMN checkin_mode TEXT NOT NULL DEFAULT 'api'`,
	`ALTER TABLE accounts ADD COLUMN checkin_at TEXT NOT NULL DEFAULT '09:00'`,
	`ALTER TABLE accounts ADD COLUMN jitter_minutes INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE accounts ADD COLUMN timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai'`,
	`ALTER TABLE accounts ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'`,
	`ALTER TABLE accounts ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE accounts ADD COLUMN last_checkin_at TEXT`,
	`ALTER TABLE accounts ADD COLUMN planned_at TEXT`,
}

var schemaV3 = []string{
	`ALTER TABLE accounts ADD COLUMN proxy_id INTEGER REFERENCES proxies(id) ON DELETE SET NULL`,
}

var schemaV4 = []string{
	`CREATE TABLE IF NOT EXISTS usage_summary_cache (
		window TEXT PRIMARY KEY CHECK(window IN ('24h', '7d', '30d')),
		value_json TEXT NOT NULL,
		synced_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
}

var schemaV5 = []string{
	`ALTER TABLE accounts ADD COLUMN last_attempt_at TEXT`,
	`ALTER TABLE checkin_logs ADD COLUMN outcome TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE checkin_logs ADD COLUMN reward TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE checkin_logs ADD COLUMN quota_before INTEGER`,
	`ALTER TABLE checkin_logs ADD COLUMN quota_after INTEGER`,
	`ALTER TABLE checkin_logs ADD COLUMN evidence_level TEXT NOT NULL DEFAULT ''`,
	// v4 wrote every attempt into last_checkin_at. A matching log outranks
	// the mutable account status (which may since have changed to running).
	`UPDATE accounts
	 SET last_attempt_at = last_checkin_at,
	     last_checkin_at = (
	         SELECT l.checked_in_at FROM checkin_logs AS l
	         WHERE l.account_id = accounts.id AND l.status IN ('succeeded','already_checked_in')
	         ORDER BY julianday(l.checked_in_at) DESC, l.id DESC LIMIT 1
	     )
	 WHERE last_checkin_at IS NOT NULL AND COALESCE((
	     SELECT l.status FROM checkin_logs AS l
	     WHERE l.account_id = accounts.id AND l.checked_in_at = accounts.last_checkin_at
	 ), status) IN ('failed','unknown','challenge_required')`,
}

// schemaV6 repairs only the known legacy browser-action false-success shape:
// Sub2API account, successful account state, a next-day plan, and a matching
// old success log with no outcome or trusted evidence. The immutable historical log is
// retained; its account-level timestamp becomes an attempt so startup can
// schedule one verification instead of trusting it as this cycle's success.
var schemaV6 = []string{
	`ALTER TABLE accounts ADD COLUMN last_attempt_planned_at TEXT`,
	`ALTER TABLE accounts ADD COLUMN last_success_started_at TEXT`,
}

// schemaV7 introduces structured plaintext account configuration (accounts.config_json)
// and the encrypted account_runtime_states table so secrets, non-secret configuration,
// and dynamic runtime session state are cleanly separated.
var schemaV7 = []string{
	`ALTER TABLE accounts ADD COLUMN config_json TEXT NOT NULL DEFAULT '{}'`,
	`CREATE TABLE IF NOT EXISTS account_runtime_states (
		account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
		ciphertext BLOB NOT NULL,
		version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
		updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
}

// migrateLegacyBrowserFalseSuccess repairs only the exact legacy Sub2API
// browser-action short-circuit signature. Compare calendar dates in each
// account's IANA timezone: UTC date() can differ by two days for adjacent local
// dates, and can differ by one day for two timestamps on the same local date.
func migrateLegacyBrowserFalseSuccess(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT a.id, a.last_checkin_at, a.planned_at, a.timezone
		FROM accounts a
		WHERE a.enabled=1 AND a.site_type='sub2api' AND a.checkin_mode='browser_action'
		  AND a.status='succeeded' AND a.last_checkin_at IS NOT NULL AND a.planned_at IS NOT NULL
		  AND EXISTS (
		    SELECT 1 FROM checkin_logs l WHERE l.account_id=a.id AND l.checked_in_at=a.last_checkin_at
		      AND l.status='succeeded' AND COALESCE(l.outcome,'')=''
		      AND l.message='already checked in today' AND COALESCE(l.reward,'')=''
		      AND l.quota_before IS NULL AND l.quota_after IS NULL
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM checkin_logs trusted WHERE trusted.account_id=a.id AND trusted.checked_in_at=a.last_checkin_at
		      AND trusted.status IN ('succeeded','already_checked_in') AND trusted.evidence_level IN ('network','dom_state')
		  )`)
	if err != nil {
		return err
	}
	type candidate struct {
		id                      int64
		last, planned, timezone string
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.last, &c.planned, &c.timezone); err != nil {
			_ = rows.Close()
			return err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range candidates {
		tz := strings.TrimSpace(c.timezone)
		if tz == "" {
			tz = "Asia/Shanghai"
		}
		loc, err := time.LoadLocation(tz)
		if err != nil {
			continue // Unknown timezone: preserve the account rather than guess.
		}
		last, err := parseDBTime(c.last)
		if err != nil {
			return err
		}
		planned, err := parseDBTime(c.planned)
		if err != nil {
			return err
		}
		lastLocal := last.In(loc)
		plannedLocal := planned.In(loc)
		nextDay := lastLocal.AddDate(0, 0, 1)
		if plannedLocal.Year() != nextDay.Year() || plannedLocal.Month() != nextDay.Month() || plannedLocal.Day() != nextDay.Day() {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE accounts
			SET last_attempt_at=last_checkin_at, last_checkin_at=NULL, planned_at=NULL, status='unknown',
				last_error='Legacy browser check-in lacked verifiable cycle evidence; scheduled for recheck.'
			WHERE id=? AND status='succeeded' AND last_checkin_at=? AND planned_at=?`, c.id, c.last, c.planned); err != nil {
			return err
		}
	}
	return nil
}

var schemaV1 = []string{
	`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value_json TEXT NOT NULL,
		updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS accounts (
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		site_type TEXT NOT NULL CHECK(site_type IN ('newapi', 'sub2api')),
		base_url TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(site_type, name)
	)`,
	`CREATE TABLE IF NOT EXISTS credentials (
		account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		ciphertext BLOB NOT NULL,
		version INTEGER NOT NULL CHECK(version > 0),
		updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY(account_id, name)
	)`,
	`CREATE TABLE IF NOT EXISTS checkin_logs (
		id INTEGER PRIMARY KEY,
		account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
		status TEXT NOT NULL,
		message TEXT NOT NULL DEFAULT '',
		checked_in_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(account_id, checked_in_at)
	)`,
	`CREATE TABLE IF NOT EXISTS usage_cache (
		account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
		value_json TEXT NOT NULL,
		fetched_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS llm_providers (
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		provider_type TEXT NOT NULL,
		config_json TEXT NOT NULL DEFAULT '{}',
		secret_ciphertext BLOB NOT NULL,
		version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS proxies (
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		proxy_url TEXT NOT NULL,
		auth_ciphertext BLOB NOT NULL,
		version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS notify_channels (
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		channel_type TEXT NOT NULL,
		config_json TEXT NOT NULL DEFAULT '{}',
		secret_ciphertext BLOB NOT NULL,
		version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS challenge_traces (
		id INTEGER PRIMARY KEY,
		account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
		challenge_type TEXT NOT NULL,
		status TEXT NOT NULL,
		metadata_json TEXT NOT NULL DEFAULT '{}',
		evidence_ciphertext BLOB,
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
}

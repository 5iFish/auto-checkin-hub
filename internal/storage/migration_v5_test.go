package storage

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestP1_3_And_P1_4_SmoothV4ToV5MigrationAndCheckInRecordSemantics(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "hub.db")
	absPath, err := filepath.Abs(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.ToSlash(absPath)
	if runtime.GOOS == "windows" {
		dbPath = "/" + dbPath
	}
	dsn := (&url.URL{Scheme: "file", Path: dbPath}).String() + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	rawDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, mig := range []struct {
		ver   int
		stmts []string
	}{
		{1, schemaV1},
		{2, schemaV2},
		{3, schemaV3},
		{4, schemaV4},
	} {
		for _, stmt := range mig.stmts {
			if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("v%d stmt failed: %v", mig.ver, err)
			}
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (?)`, mig.ver); err != nil {
			t.Fatal(err)
		}
	}
	// Seed pre-existing v4 account and checkin_log rows.
	legacyCheckedAt := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO accounts(id, name, site_type, base_url, enabled, auth_mode, checkin_mode, checkin_at, jitter_minutes, timezone, status, last_error, last_checkin_at)
		VALUES (1, 'legacy-acct', 'newapi', 'https://legacy.test', 1, 'token', 'api', '09:00', 0, 'Asia/Shanghai', 'succeeded', '', ?)
	`, legacyCheckedAt.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO checkin_logs(account_id, status, message, checked_in_at)
		VALUES (1, 'succeeded', 'legacy check-in ok', ?)
	`, legacyCheckedAt.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// Open with storage.Open() -> must smoothly migrate v4 -> v5 preserving all existing rows.
	vault, err := NewVault(bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, vault)
	if err != nil {
		t.Fatalf("v4->v5 migration failed: %v", err)
	}
	defer store.Close()

	acct, err := store.GetAccount(ctx, 1)
	if err != nil {
		t.Fatalf("legacy account lost after migration: %v", err)
	}
	if acct.Name != "legacy-acct" || acct.LastCheckInAt == nil || !acct.LastCheckInAt.Equal(legacyCheckedAt) || acct.LastAttemptAt != nil {
		t.Fatalf("unexpected migrated account: %+v", acct)
	}
	oldLogs, err := store.RecentCheckInLogs(ctx, 1, legacyCheckedAt.Add(time.Hour))
	if err != nil || len(oldLogs) != 1 || oldLogs[0].Message != "legacy check-in ok" || oldLogs[0].Status != "succeeded" {
		t.Fatalf("legacy checkin_logs damaged: %+v err=%v", oldLogs, err)
	}

	// P1-3: Failed/unknown/challenge_required MUST NOT overwrite accounts.last_checkin_at, ONLY last_attempt_at.
	failAt := legacyCheckedAt.Add(24 * time.Hour)
	for _, status := range []string{"failed", "unknown", "challenge_required"} {
		failAt = failAt.Add(time.Minute)
		if err := store.SaveCheckInRecord(ctx, 1, CheckInRecord{
			Status:      status,
			Outcome:     status,
			Message:     "attempt " + status,
			CheckedInAt: failAt,
		}); err != nil {
			t.Fatal(err)
		}
		acct, err = store.GetAccount(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if acct.Status != status {
			t.Fatalf("expected status %q, got %q", status, acct.Status)
		}
		if acct.LastCheckInAt == nil || !acct.LastCheckInAt.Equal(legacyCheckedAt) {
			t.Fatalf("status %q overwrote last_checkin_at: got %v want %v", status, acct.LastCheckInAt, legacyCheckedAt)
		}
		if acct.LastAttemptAt == nil || !acct.LastAttemptAt.Equal(failAt) {
			t.Fatalf("status %q did not update last_attempt_at: got %v want %v", status, acct.LastAttemptAt, failAt)
		}
	}

	// P1-4: already_checked_in updates last_checkin_at and persists rich columns independently.
	alreadyAt := failAt.Add(5 * time.Minute)
	qb, qa := int64(500000), int64(1000000)
	if err := store.SaveCheckInRecord(ctx, 1, CheckInRecord{
		Status:        "already_checked_in",
		Outcome:       "already_checked_in",
		Message:       "already checked in today (credited at 00:12:53, +$25.00)",
		Reward:        "$25.00",
		QuotaBefore:   &qb,
		QuotaAfter:    &qa,
		EvidenceLevel: "network",
		CheckedInAt:   alreadyAt,
	}); err != nil {
		t.Fatal(err)
	}
	acct, err = store.GetAccount(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if acct.Status != "already_checked_in" || acct.LastCheckInAt == nil || !acct.LastCheckInAt.Equal(alreadyAt) || acct.LastAttemptAt == nil || !acct.LastAttemptAt.Equal(alreadyAt) {
		t.Fatalf("already_checked_in did not update account state properly: %+v", acct)
	}
	logs, err := store.RecentCheckInLogs(ctx, 1, alreadyAt.Add(time.Minute))
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected logs, got %+v err=%v", logs, err)
	}
	latest := logs[0]
	if latest.Status != "already_checked_in" || latest.Outcome != "already_checked_in" || latest.Reward != "$25.00" ||
		latest.QuotaBefore == nil || *latest.QuotaBefore != qb || latest.QuotaAfter == nil || *latest.QuotaAfter != qa ||
		latest.EvidenceLevel != "network" {
		t.Fatalf("rich checkin_log columns not persisted: %+v", latest)
	}
}

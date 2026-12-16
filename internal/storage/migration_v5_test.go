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
	// v4 stored a failed 09:05 attempt in last_checkin_at; one account has no
	// prior success, while the other retains a known prior-day successful log.
	failedAt := legacyCheckedAt.Add(24*time.Hour + 5*time.Minute)
	plannedAt := failedAt.Add(-5 * time.Minute)
	for _, account := range []struct {
		id                      int64
		name, status, logStatus string
	}{
		{2, "v4-failed-only", "failed", "failed"},
		{3, "v4-failed-after-success", "failed", "failed"},
		{4, "v4-running-after-failure", "running", "failed"},
		{5, "v4-status-only", "challenge_required", ""},
		{6, "v4-success-before-status-change", "failed", "succeeded"},
	} {
		if _, err := rawDB.ExecContext(ctx, `
			INSERT INTO accounts(id,name,site_type,base_url,enabled,auth_mode,checkin_mode,checkin_at,jitter_minutes,timezone,status,last_error,last_checkin_at,planned_at)
			VALUES(?,?, 'newapi','https://legacy.test',1,'token','api','09:00',0,'Asia/Shanghai',?,?,?,?)`,
			account.id, account.name, account.status, account.status, failedAt.Format(time.RFC3339Nano), plannedAt.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		if account.logStatus != "" {
			if _, err := rawDB.ExecContext(ctx, `INSERT INTO checkin_logs(account_id,status,message,checked_in_at) VALUES(?,?,?,?)`,
				account.id, account.logStatus, account.logStatus, failedAt.Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO checkin_logs(account_id,status,message,checked_in_at) VALUES(3,'succeeded','prior success',?)`, legacyCheckedAt.Format(time.RFC3339Nano)); err != nil {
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
	for _, id := range []int64{2, 4, 5} {
		failedOnly, err := store.GetAccount(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if failedOnly.LastCheckInAt != nil || failedOnly.LastAttemptAt == nil || !failedOnly.LastAttemptAt.Equal(failedAt) || failedOnly.PlannedAt == nil || !failedOnly.PlannedAt.Equal(plannedAt) {
			t.Fatalf("v4 failed attempt masqueraded as success or lost its plan: %+v", failedOnly)
		}
	}
	knownSuccess, err := store.GetAccount(ctx, 6)
	if err != nil || knownSuccess.LastCheckInAt == nil || !knownSuccess.LastCheckInAt.Equal(failedAt) {
		t.Fatalf("matching success log was lost: %+v err=%v", knownSuccess, err)
	}
	priorSuccess, err := store.GetAccount(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if priorSuccess.LastCheckInAt == nil || !priorSuccess.LastCheckInAt.Equal(legacyCheckedAt) || priorSuccess.LastAttemptAt == nil || !priorSuccess.LastAttemptAt.Equal(failedAt) {
		t.Fatalf("migration failed to preserve known prior success and failed attempt: %+v", priorSuccess)
	}
	var integrity string
	if err := store.DB().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("SQLite integrity_check=%q err=%v", integrity, err)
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
func TestV6MigrationSchedulesOnlyLegacyBrowserFalseSuccessForRecheck(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "hub.db")
	abs, err := filepath.Abs(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.ToSlash(abs)
	if runtime.GOOS == "windows" {
		dbPath = "/" + dbPath
	}
	dsn := (&url.URL{Scheme: "file", Path: dbPath}).String() + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, mig := range []struct {
		v     int
		stmts []string
	}{{1, schemaV1}, {2, schemaV2}, {3, schemaV3}, {4, schemaV4}, {5, schemaV5}} {
		for _, stmt := range mig.stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("v%d: %v", mig.v, err)
			}
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO schema_migrations(version) VALUES (?)", mig.v); err != nil {
			t.Fatal(err)
		}
	}
	rows := []struct {
		id                   int
		site, mode, evidence string
		at                   time.Time
	}{
		{1, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{5, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{6, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 17, 51, 13, 0, time.UTC)},
		{2, "newapi", "browser_action", "", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{3, "sub2api", "api", "", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{4, "sub2api", "browser_action", "network", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{7, "sub2api", "browser_action", "dom_state", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{8, "sub2api", "browser_action", "dom", time.Date(2026, 12, 15, 12, 32, 39, 0, time.UTC)},
		{9, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 0, 30, 0, 0, time.UTC)},
		{10, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 0, 30, 0, 0, time.UTC)},
		{11, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 0, 30, 0, 0, time.UTC)},
		{12, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 0, 30, 0, 0, time.UTC)},
		{13, "sub2api", "browser_action", "", time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)},
		{14, "sub2api", "browser_action", "", time.Date(2026, 12, 15, 0, 30, 0, 0, time.UTC)},
		{15, "sub2api", "browser_action", "", time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)},
	}
	for _, row := range rows {
		loc := time.FixedZone("CST", 8*60*60)
		row.at = time.Date(row.at.Year(), row.at.Month(), row.at.Day(), row.at.Hour(), row.at.Minute(), row.at.Second(), 0, loc).UTC()
		minute := 30
		if row.id == 6 {
			minute = 20
		}
		plannedYear, plannedMonth, plannedDay := 2026, time.December, 16
		plannedHour, plannedMinute := 12, minute
		if row.id == 9 {
			plannedDay, plannedHour, plannedMinute = 15, 9, 0
		}
		if row.id == 10 || row.id == 11 || row.id == 12 || row.id == 14 {
			plannedDay, plannedHour, plannedMinute = 16, 9, 0
		}
		if row.id == 13 {
			plannedYear, plannedMonth, plannedDay, plannedHour, plannedMinute = 2027, time.January, 1, 9, 0
		}
		if row.id == 15 {
			plannedYear, plannedMonth, plannedDay, plannedHour, plannedMinute = 2027, time.January, 2, 9, 0
		}
		planned := time.Date(plannedYear, plannedMonth, plannedDay, plannedHour, plannedMinute, 0, 0, loc).UTC()
		message := "already checked in today"
		if row.id == 1 {
			message = "browser action check-in succeeded [network]"
		}
		tz := "Asia/Shanghai"
		switch row.id {
		case 11:
			tz = ""
		case 12:
			tz = "   "
		case 14:
			tz = "Invalid/Timezone"
		}
		_, err := db.ExecContext(ctx, `INSERT INTO accounts(id,name,site_type,base_url,enabled,auth_mode,checkin_mode,checkin_at,jitter_minutes,timezone,status,last_checkin_at,planned_at) VALUES(?, 'acct' || ?,'' || ?, 'https://legacy.test',1,'token',?, '12:30',0,?,'succeeded',?,?)`, row.id, row.id, row.site, row.mode, tz, row.at.Format(time.RFC3339Nano), planned.Format(time.RFC3339Nano))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(ctx, `INSERT INTO checkin_logs(account_id,status,message,checked_in_at,outcome,evidence_level) VALUES(?,'succeeded',?,?,'',?)`, row.id, message, row.at.Format(time.RFC3339Nano), row.evidence)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	vault, err := NewVault(bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for id := int64(1); id <= 15; id++ {
		a, err := store.GetAccount(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if id == 5 || id == 6 || id == 8 || id == 10 || id == 11 || id == 12 || id == 13 {
			wantAttempt := time.Date(2026, 12, 15, 4, 32, 39, 0, time.UTC)
			if id == 6 {
				wantAttempt = time.Date(2026, 12, 15, 9, 51, 13, 0, time.UTC)
			}
			if id == 10 || id == 11 || id == 12 {
				wantAttempt = time.Date(2026, 12, 14, 16, 30, 0, 0, time.UTC)
			}
			if id == 13 {
				wantAttempt = time.Date(2026, 12, 31, 15, 30, 0, 0, time.UTC)
			}
			if a.Status != "unknown" || a.LastCheckInAt != nil || a.LastAttemptAt == nil || !a.LastAttemptAt.Equal(wantAttempt) || a.PlannedAt != nil {
				t.Fatalf("expected narrowly matched legacy false-success to become recheckable only: %+v", a)
			}
			logs, err := store.ListCheckInLogs(ctx, id, time.Time{})
			wantMessage := "already checked in today"
			if err != nil || len(logs) != 1 || logs[0].Message != wantMessage {
				t.Fatalf("historical log changed: %+v %v", logs, err)
			}
		} else if a.Status != "succeeded" || a.LastCheckInAt == nil || a.LastAttemptAt != nil || a.PlannedAt == nil {
			t.Fatalf("unrelated/trusted result was modified: %+v", a)
		}
	}
}

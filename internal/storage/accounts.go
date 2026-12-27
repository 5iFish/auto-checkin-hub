package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var ErrAccountNotFound = errors.New("account not found")

type Account struct {
	ID                   int64         `json:"id"`
	Name                 string        `json:"name"`
	SiteType             string        `json:"site_type"`
	BaseURL              string        `json:"base_url"`
	Enabled              bool          `json:"enabled"`
	AuthMode             string        `json:"auth_mode"`
	CheckInMode          string        `json:"checkin_mode"`
	CheckInAt            string        `json:"checkin_at"`
	JitterMinutes        int           `json:"jitter_minutes"`
	Timezone             string        `json:"timezone"`
	ProxyID              int64         `json:"proxy_id,omitempty"`
	ProxyName            string        `json:"proxy_name,omitempty"`
	Config               AccountConfig `json:"config"`
	Status               string        `json:"status"`
	LastError            string        `json:"last_error,omitempty"`
	LastCheckInAt        *time.Time    `json:"last_checkin_at,omitempty"`
	LastAttemptAt        *time.Time    `json:"last_attempt_at,omitempty"`
	LastSuccessStartedAt *time.Time    `json:"-"`
	LastAttemptPlannedAt *time.Time    `json:"-"`
	PlannedAt            *time.Time    `json:"planned_at,omitempty"`
	CreatedAt            time.Time     `json:"created_at"`
	UpdatedAt            time.Time     `json:"updated_at"`
}

type AccountInput struct {
	Name          string
	SiteType      string
	BaseURL       string
	Enabled       bool
	AuthMode      string
	CheckInMode   string
	CheckInAt     string
	JitterMinutes int
	Timezone      string
	ProxyID       int64
	Config        AccountConfig
}

func proxyIDValue(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func (s *Store) CreateAccount(ctx context.Context, name, siteType, baseURL string) (int64, error) {
	def := config.Default().Schedule
	return s.CreateAccountWithOptions(ctx, AccountInput{Name: name, SiteType: siteType, BaseURL: baseURL, Enabled: true, AuthMode: "token", CheckInMode: "api", CheckInAt: def.CheckInAt, JitterMinutes: def.JitterMinutes, Timezone: def.Timezone})
}

func (s *Store) CreateAccountWithOptions(ctx context.Context, in AccountInput) (int64, error) {
	def := config.Default().Schedule
	cfgJSON, err := json.Marshal(in.Config.Normalize())
	if err != nil {
		return 0, fmt.Errorf("encode account config: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO accounts(name,site_type,base_url,enabled,auth_mode,checkin_mode,checkin_at,jitter_minutes,timezone,proxy_id,config_json)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, in.Name, in.SiteType, in.BaseURL, in.Enabled, defaultValue(in.AuthMode, "token"), defaultValue(in.CheckInMode, "api"), defaultValue(in.CheckInAt, def.CheckInAt), in.JitterMinutes, defaultValue(in.Timezone, def.Timezone), proxyIDValue(in.ProxyID), string(cfgJSON))
	if err != nil {
		return 0, fmt.Errorf("create account: %w", err)
	}
	return result.LastInsertId()
}

func (s *Store) UpdateAccount(ctx context.Context, id int64, in AccountInput) error {
	cfgJSON, err := json.Marshal(in.Config.Normalize())
	if err != nil {
		return fmt.Errorf("encode account config: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `UPDATE accounts SET name=?,site_type=?,base_url=?,enabled=?,auth_mode=?,checkin_mode=?,checkin_at=?,jitter_minutes=?,timezone=?,proxy_id=?,config_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, in.Name, in.SiteType, in.BaseURL, in.Enabled, in.AuthMode, in.CheckInMode, in.CheckInAt, in.JitterMinutes, in.Timezone, proxyIDValue(in.ProxyID), string(cfgJSON), id)
	if err != nil {
		return fmt.Errorf("update account: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrAccountNotFound
	}
	return nil
}

func (s *Store) DeleteAccount(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM accounts WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("delete account: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrAccountNotFound
	}
	return nil
}

const accountSelect = `SELECT a.id,a.name,a.site_type,a.base_url,a.enabled,a.auth_mode,a.checkin_mode,a.checkin_at,a.jitter_minutes,a.timezone,COALESCE(a.config_json,'{}'),a.status,a.last_error,a.last_checkin_at,a.last_attempt_at,a.last_attempt_planned_at,a.last_success_started_at,a.planned_at,a.proxy_id,COALESCE(p.name,''),a.created_at,a.updated_at FROM accounts a LEFT JOIN proxies p ON p.id=a.proxy_id`

func (s *Store) GetAccount(ctx context.Context, id int64) (Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, accountSelect+` WHERE a.id=?`, id))
}

func (s *Store) ListAccounts(ctx context.Context) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, accountSelect+` ORDER BY a.id`)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer rows.Close()
	accounts := make([]Account, 0)
	for rows.Next() {
		account, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return accounts, nil
}

type rowScanner interface{ Scan(...any) error }

func scanAccount(row rowScanner) (Account, error) {
	var a Account
	var enabled int
	var rawConfig string
	var last, lastAttempt, lastAttemptPlanned, successStart, planned sql.NullString
	var proxyID sql.NullInt64
	var created, updated string
	err := row.Scan(&a.ID, &a.Name, &a.SiteType, &a.BaseURL, &enabled, &a.AuthMode, &a.CheckInMode, &a.CheckInAt, &a.JitterMinutes, &a.Timezone, &rawConfig, &a.Status, &a.LastError, &last, &lastAttempt, &lastAttemptPlanned, &successStart, &planned, &proxyID, &a.ProxyName, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrAccountNotFound
	}
	if err != nil {
		return Account{}, fmt.Errorf("read account: %w", err)
	}
	a.Enabled = enabled != 0
	if rawConfig != "" && rawConfig != "{}" {
		if err := json.Unmarshal([]byte(rawConfig), &a.Config); err != nil {
			return Account{}, fmt.Errorf("decode account config: %w", err)
		}
		a.Config = a.Config.Normalize()
	}
	if proxyID.Valid {
		a.ProxyID = proxyID.Int64
	}
	parse := func(raw sql.NullString) (*time.Time, error) {
		if !raw.Valid {
			return nil, nil
		}
		t, err := parseDBTime(raw.String)
		if err != nil {
			return nil, err
		}
		return &t, nil
	}
	if a.LastCheckInAt, err = parse(last); err != nil {
		return Account{}, err
	}
	if a.LastAttemptAt, err = parse(lastAttempt); err != nil {
		return Account{}, err
	}
	if a.LastAttemptPlannedAt, err = parse(lastAttemptPlanned); err != nil {
		return Account{}, err
	}
	if a.LastSuccessStartedAt, err = parse(successStart); err != nil {
		return Account{}, err
	}
	if a.PlannedAt, err = parse(planned); err != nil {
		return Account{}, err
	}
	if a.CreatedAt, err = parseDBTime(created); err != nil {
		return Account{}, err
	}
	if a.UpdatedAt, err = parseDBTime(updated); err != nil {
		return Account{}, err
	}
	return a, nil
}

func parseDBTime(raw string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02 15:04:05.999999999-07:00"} {
		if value, err := time.Parse(layout, raw); err == nil {
			return value, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

func (s *Store) SetAccountStatus(ctx context.Context, id int64, status, lastError string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE accounts SET status=?,last_error=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, status, lastError, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrAccountNotFound
	}
	return nil
}

// RecoverRunningAccounts resets any stale "running" account statuses left behind
// by an unexpected process restart or OOM kill without overwriting last_checkin_at,
// updating last_attempt_at and recording failure history for diagnostics.
func (s *Store) RecoverRunningAccounts(ctx context.Context, reason string) (int64, error) {
	if reason == "" {
		reason = "interrupted by server restart"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("recover running accounts: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM accounts WHERE status='running'`)
	if err != nil {
		return 0, fmt.Errorf("recover running accounts: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("recover running accounts: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("recover running accounts: %w", err)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("recover running accounts: %w", err)
	}
	if len(ids) == 0 {
		if err := tx.Commit(); err != nil {
			return 0, fmt.Errorf("recover running accounts: %w", err)
		}
		return 0, nil
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO checkin_logs(account_id,status,outcome,message,checked_in_at)
			VALUES(?,?,?,?,?)
			ON CONFLICT(account_id,checked_in_at) DO UPDATE SET status=excluded.status,outcome=excluded.outcome,message=excluded.message`,
			id, "failed", "failed", reason, ts); err != nil {
			return 0, fmt.Errorf("recover running accounts log: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE accounts SET status='failed',last_error=?,last_attempt_at=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='running'`,
			reason, ts, id); err != nil {
			return 0, fmt.Errorf("recover running accounts: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("recover running accounts: %w", err)
	}
	return int64(len(ids)), nil
}

func (s *Store) SetAccountPlannedAt(ctx context.Context, id int64, planned time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE accounts SET planned_at=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, planned.UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrAccountNotFound
	}
	return nil
}

// WAFRetry records the next slot and the daily retry it reserves. The slot,
// budget and check-in result must commit together, including after a restart.
type WAFRetry struct {
	Date      string
	Number    int
	PlannedAt time.Time
}

type CheckInRecord struct {
	WAFRetry        *WAFRetry
	StartedAt       *time.Time
	AttemptedPlanAt *time.Time
	Status          string
	Outcome         string
	Message         string
	Reward          string
	QuotaBefore     *int64
	QuotaAfter      *int64
	EvidenceLevel   string
	CheckedInAt     time.Time
}

func nullableTime(v *time.Time) any {
	if v == nil {
		return nil
	}
	return v.UTC().Format(time.RFC3339Nano)
}

func nullableInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func (s *Store) SaveCheckIn(ctx context.Context, id int64, status, message string, checkedAt time.Time) error {
	return s.SaveCheckInRecord(ctx, id, CheckInRecord{
		Status:      status,
		Outcome:     status,
		Message:     message,
		CheckedInAt: checkedAt,
	})
}

func (s *Store) SaveCheckInRecord(ctx context.Context, id int64, record CheckInRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if retry := record.WAFRetry; retry != nil {
		result, err := tx.ExecContext(ctx, `UPDATE accounts SET planned_at=? WHERE id=? AND enabled=1 AND planned_at=?`, nullableTime(&retry.PlannedAt), id, nullableTime(record.AttemptedPlanAt))
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("WAF retry plan changed")
		}
		if err := s.updateRuntimeTx(ctx, tx, id, func(state *AccountRuntimeState) error {
			if state.WAFRetryDate != retry.Date {
				state.WAFRetryDate, state.WAFRetryCount = retry.Date, 0
			}
			if retry.Number != state.WAFRetryCount+1 {
				return errors.New("WAF retry budget changed")
			}
			state.WAFRetryCount = retry.Number
			return nil
		}); err != nil {
			return err
		}
	}
	outcome := record.Outcome
	if outcome == "" {
		outcome = record.Status
	}
	ts := record.CheckedInAt.UTC().Format(time.RFC3339Nano)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkin_logs(account_id,status,outcome,message,reward,quota_before,quota_after,evidence_level,checked_in_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(account_id,checked_in_at) DO UPDATE SET
			status=excluded.status,
			outcome=excluded.outcome,
			message=excluded.message,
			reward=excluded.reward,
			quota_before=excluded.quota_before,
			quota_after=excluded.quota_after,
			evidence_level=excluded.evidence_level`,
		id, record.Status, outcome, record.Message, record.Reward, nullableInt64(record.QuotaBefore), nullableInt64(record.QuotaAfter), record.EvidenceLevel, ts); err != nil {
		return fmt.Errorf("save check-in log: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE accounts
		SET status=?,
			last_error=CASE WHEN ? IN ('succeeded','already_checked_in') THEN '' ELSE ? END,
			last_attempt_at=?,
			last_attempt_planned_at=CASE WHEN ? IS NOT NULL THEN ? ELSE last_attempt_planned_at END,
			last_success_started_at=CASE WHEN ? IN ('succeeded','already_checked_in') THEN ? ELSE last_success_started_at END,
			last_checkin_at=CASE WHEN ? IN ('succeeded','already_checked_in') THEN ? ELSE last_checkin_at END,
			updated_at=CURRENT_TIMESTAMP
		WHERE id=?`,
		record.Status, record.Status, record.Message, ts, nullableTime(record.AttemptedPlanAt), nullableTime(record.AttemptedPlanAt), record.Status, nullableTime(record.StartedAt), record.Status, ts, id); err != nil {
		return err
	}
	return tx.Commit()
}

type CheckInLog struct {
	ID            int64     `json:"id"`
	AccountID     int64     `json:"account_id"`
	Status        string    `json:"status"`
	Outcome       string    `json:"outcome,omitempty"`
	Message       string    `json:"message"`
	Reward        string    `json:"reward,omitempty"`
	QuotaBefore   *int64    `json:"quota_before,omitempty"`
	QuotaAfter    *int64    `json:"quota_after,omitempty"`
	EvidenceLevel string    `json:"evidence_level,omitempty"`
	CheckedInAt   time.Time `json:"checked_in_at"`
}

func (s *Store) ListCheckInLogs(ctx context.Context, accountID int64, since time.Time) ([]CheckInLog, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,account_id,status,outcome,message,reward,quota_before,quota_after,evidence_level,checked_in_at FROM checkin_logs WHERE account_id=? AND datetime(checked_in_at)>=datetime(?) ORDER BY datetime(checked_in_at) DESC`, accountID, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CheckInLog, 0)
	for rows.Next() {
		var x CheckInLog
		var raw string
		var qBefore, qAfter sql.NullInt64
		if err := rows.Scan(&x.ID, &x.AccountID, &x.Status, &x.Outcome, &x.Message, &x.Reward, &qBefore, &qAfter, &x.EvidenceLevel, &raw); err != nil {
			return nil, err
		}
		if qBefore.Valid {
			v := qBefore.Int64
			x.QuotaBefore = &v
		}
		if qAfter.Valid {
			v := qAfter.Int64
			x.QuotaAfter = &v
		}
		var e error
		x.CheckedInAt, e = parseDBTime(raw)
		if e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) RecentCheckInLogs(ctx context.Context, accountID int64, now time.Time) ([]CheckInLog, error) {
	return s.ListCheckInLogs(ctx, accountID, now.AddDate(0, 0, -30))
}

func (s *Store) SaveUsageCache(ctx context.Context, accountID int64, value any, fetchedAt time.Time) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO usage_cache(account_id,value_json,fetched_at) VALUES(?,?,?) ON CONFLICT(account_id) DO UPDATE SET value_json=excluded.value_json,fetched_at=excluded.fetched_at`, accountID, string(raw), fetchedAt.UTC().Format(time.RFC3339Nano))
	return err
}
func (s *Store) GetUsageCache(ctx context.Context, accountID int64, target any) (time.Time, bool, error) {
	var raw, fetched string
	err := s.db.QueryRowContext(ctx, `SELECT value_json,fetched_at FROM usage_cache WHERE account_id=?`, accountID).Scan(&raw, &fetched)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return time.Time{}, false, err
	}
	t, err := parseDBTime(fetched)
	return t, true, err
}

// MergeUsageCacheProfile updates Profile, Usage, and RefreshedAt in the typed
// UsageCache row while preserving previously cached UsageStats and Models.
func (s *Store) MergeUsageCacheProfile(ctx context.Context, accountID int64, profile *provider.AccountProfile, usage *provider.UsageSnapshot, refreshedAt time.Time) error {
	var existing UsageCache
	_, hasExisting, readErr := s.GetUsageCache(ctx, accountID, &existing)
	if readErr != nil || !hasExisting {
		existing = UsageCache{}
	}
	existing.Profile = profile
	existing.Usage = usage
	existing.Warnings = nil
	existing.RefreshedAt = refreshedAt.UTC()
	return s.SaveUsageCache(ctx, accountID, existing, existing.RefreshedAt)
}

func (s *Store) DueAccounts(ctx context.Context, now time.Time) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, accountSelect+` WHERE a.enabled=1 AND (a.planned_at IS NULL OR a.planned_at<=?) ORDER BY COALESCE(a.planned_at,'')`, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Account, 0)
	for rows.Next() {
		a, e := scanAccount(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

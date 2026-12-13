package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func validUsageWindow(window string) bool {
	return window == "24h" || window == "7d" || window == "30d"
}

// SaveUsageSummaryCache persists one aggregated window snapshot. Only
// aggregate counters and per-bucket model token totals belong here.
func (s *Store) SaveUsageSummaryCache(ctx context.Context, window string, value any, syncedAt time.Time) error {
	if !validUsageWindow(window) {
		return fmt.Errorf("invalid usage window %q", window)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode usage summary cache: %w", err)
	}
	if syncedAt.IsZero() {
		syncedAt = time.Now().UTC()
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO usage_summary_cache(window, value_json, synced_at) VALUES(?, ?, ?)
		ON CONFLICT(window) DO UPDATE SET value_json = excluded.value_json, synced_at = excluded.synced_at`,
		window, string(raw), syncedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save usage summary cache: %w", err)
	}
	return nil
}

// GetUsageSummaryCache reads the cached aggregated summary for one window.
func (s *Store) GetUsageSummaryCache(ctx context.Context, window string, target any) (time.Time, bool, error) {
	if !validUsageWindow(window) {
		return time.Time{}, false, fmt.Errorf("invalid usage window %q", window)
	}
	var raw, synced string
	err := s.db.QueryRowContext(ctx, `SELECT value_json, synced_at FROM usage_summary_cache WHERE window = ?`, window).Scan(&raw, &synced)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("read usage summary cache: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return time.Time{}, false, fmt.Errorf("decode usage summary cache: %w", err)
	}
	t, err := parseDBTime(synced)
	if err != nil {
		return time.Time{}, false, err
	}
	return t, true, nil
}

// ClearUsageSummaryCache clears one window (or all windows when window == "").
func (s *Store) ClearUsageSummaryCache(ctx context.Context, window string) error {
	if window == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM usage_summary_cache`)
		return err
	}
	if !validUsageWindow(window) {
		return fmt.Errorf("invalid usage window %q", window)
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM usage_summary_cache WHERE window = ?`, window)
	return err
}

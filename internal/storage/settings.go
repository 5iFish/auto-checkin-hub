package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	DashboardPreferencesSettingKey = "dashboard_preferences"
	EvidencePreferencesSettingKey  = "evidence_preferences"
)

type DashboardPreferences struct {
	AutoRefreshSeconds int `json:"auto_refresh_seconds"`
}

type EvidencePreferences struct {
	RetainRedactedScreenshots bool `json:"retain_redacted_screenshots"`
}

func (s *Store) GetSetting(ctx context.Context, key string, target any) (bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read setting: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return false, fmt.Errorf("decode setting: %w", err)
	}
	return true, nil
}

func (s *Store) SetSetting(ctx context.Context, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode setting: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = CURRENT_TIMESTAMP`, key, string(raw)); err != nil {
		return fmt.Errorf("write setting: %w", err)
	}
	return nil
}

func (s *Store) DeleteSetting(ctx context.Context, key string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	if err != nil {
		return false, fmt.Errorf("delete setting: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete setting rows affected: %w", err)
	}
	return affected > 0, nil
}

// MigrateLegacySettings idempotently splits the legacy retain_redacted_screenshots
// field out of settings["dashboard_preferences"] into settings["evidence_preferences"].
func (s *Store) MigrateLegacySettings(ctx context.Context) error {
	var hasSettings bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings')`).Scan(&hasSettings); err != nil {
		return fmt.Errorf("check settings table: %w", err)
	}
	if !hasSettings {
		return nil
	}
	var rawDashboard map[string]json.RawMessage
	exists, err := s.GetSetting(ctx, DashboardPreferencesSettingKey, &rawDashboard)
	if err != nil || !exists {
		return err
	}
	rawRetain, hasLegacyRetain := rawDashboard["retain_redacted_screenshots"]
	if !hasLegacyRetain {
		return nil
	}
	var existingEvidence EvidencePreferences
	evidenceExists, err := s.GetSetting(ctx, EvidencePreferencesSettingKey, &existingEvidence)
	if err != nil {
		return err
	}
	if !evidenceExists {
		var retain bool
		if err := json.Unmarshal(rawRetain, &retain); err != nil {
			return fmt.Errorf("decode legacy retain_redacted_screenshots: %w", err)
		}
		if err := s.SetSetting(ctx, EvidencePreferencesSettingKey, EvidencePreferences{RetainRedactedScreenshots: retain}); err != nil {
			return err
		}
	}
	var autoRefresh int
	if rawRefresh, ok := rawDashboard["auto_refresh_seconds"]; ok {
		if err := json.Unmarshal(rawRefresh, &autoRefresh); err != nil {
			return fmt.Errorf("decode legacy auto_refresh_seconds: %w", err)
		}
	}
	return s.SetSetting(ctx, DashboardPreferencesSettingKey, DashboardPreferences{AutoRefreshSeconds: autoRefresh})
}

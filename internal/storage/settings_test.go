package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
)

func TestMigrateLegacySettingsSplitsEvidencePreferencesIdempotently(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	vault, err := NewVault(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}

	// Seed legacy combined dashboard_preferences payload.
	if err := store.SetSetting(ctx, DashboardPreferencesSettingKey, map[string]any{
		"auto_refresh_seconds":        1800,
		"retain_redacted_screenshots": true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open triggers automatic idempotent migration.
	store, err = Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var evidence EvidencePreferences
	found, err := store.GetSetting(ctx, EvidencePreferencesSettingKey, &evidence)
	if err != nil || !found || !evidence.RetainRedactedScreenshots {
		t.Fatalf("expected migrated evidence_preferences=true, got found=%v pref=%+v err=%v", found, evidence, err)
	}

	var rawDashboard map[string]json.RawMessage
	found, err = store.GetSetting(ctx, DashboardPreferencesSettingKey, &rawDashboard)
	if err != nil || !found {
		t.Fatalf("expected dashboard_preferences to remain, found=%v err=%v", found, err)
	}
	if _, hasLegacy := rawDashboard["retain_redacted_screenshots"]; hasLegacy {
		t.Fatalf("legacy retain_redacted_screenshots should be stripped from dashboard_preferences: %v", rawDashboard)
	}
	var dash DashboardPreferences
	if _, err := store.GetSetting(ctx, DashboardPreferencesSettingKey, &dash); err != nil || dash.AutoRefreshSeconds != 1800 {
		t.Fatalf("expected auto_refresh_seconds=1800 preserved, got %+v err=%v", dash, err)
	}

	// Update evidence_preferences to false, re-run migration, and verify it is NOT overwritten.
	if err := store.SetSetting(ctx, EvidencePreferencesSettingKey, EvidencePreferences{RetainRedactedScreenshots: false}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateLegacySettings(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSetting(ctx, EvidencePreferencesSettingKey, &evidence); err != nil || evidence.RetainRedactedScreenshots {
		t.Fatalf("idempotent migration must not overwrite existing evidence_preferences: %+v err=%v", evidence, err)
	}
}

func TestDeleteSettingIsIdempotent(t *testing.T) {
	ctx := context.Background()
	vault, err := NewVault(bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if deleted, err := store.DeleteSetting(ctx, "browser.auto_resident_account_ids"); err != nil || deleted {
		t.Fatalf("missing key delete = (%v, %v), want (false, nil)", deleted, err)
	}
	if err := store.SetSetting(ctx, "browser.auto_resident_account_ids", []int64{10, 8, 4, 2}); err != nil {
		t.Fatal(err)
	}
	if deleted, err := store.DeleteSetting(ctx, "browser.auto_resident_account_ids"); err != nil || !deleted {
		t.Fatalf("existing key delete = (%v, %v), want (true, nil)", deleted, err)
	}
	var ids []int64
	if found, err := store.GetSetting(ctx, "browser.auto_resident_account_ids", &ids); err != nil || found {
		t.Fatalf("deleted setting still exists: found=%v ids=%v err=%v", found, ids, err)
	}
}

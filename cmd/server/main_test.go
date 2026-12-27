package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestResolveEffectiveSchedulePrefersDatabaseOverConfig(t *testing.T) {
	vault, err := storage.NewVault(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fallback := config.ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 10, Timezone: "Asia/Shanghai"}
	got, err := resolveEffectiveSchedule(context.Background(), store, fallback)
	if err != nil || got != fallback {
		t.Fatalf("expected fallback schedule when DB unset: got=%+v err=%v", got, err)
	}

	// Simulate persisted DB schedule (and legacy capitalized keys from pre-tag writes).
	saved := config.ScheduleConfig{CheckInAt: "07:15", JitterMinutes: 25, Timezone: "UTC"}
	if err := store.SetSetting(context.Background(), "schedule", saved); err != nil {
		t.Fatal(err)
	}
	got, err = resolveEffectiveSchedule(context.Background(), store, fallback)
	if err != nil || got != saved {
		t.Fatalf("expected DB schedule to take precedence over config: got=%+v want=%+v err=%v", got, saved, err)
	}
	// A legacy schedule has no limits. Inherit these from YAML/environment,
	// then prefer all explicit DB values on restart.
	fallback = config.Default().Schedule
	fallback.MinSpacingMinutes = 22
	fallback.WAFRetryDelaysMinutes = [3]int{12, 25, 70}
	fallback.WAFMaxDailyRetries = 4
	got, err = resolveEffectiveSchedule(context.Background(), store, fallback)
	if err != nil || got != saved.WithLimitsFrom(fallback) {
		t.Fatalf("missing legacy fallback: %+v, %v", got, err)
	}
	saved.MinSpacingMinutes = 20
	saved.WAFRetryDelaysMinutes = [3]int{5, 15, 30}
	saved.WAFMaxDailyRetries = 2
	if err := store.SetSetting(context.Background(), "schedule", saved); err != nil {
		t.Fatal(err)
	}
	got, err = resolveEffectiveSchedule(context.Background(), store, fallback)
	if err != nil || got != saved {
		t.Fatalf("lost custom limits: %+v, %v", got, err)
	}
}

func TestResolveEffectiveEvidenceScreenshots(t *testing.T) {
	vault, err := storage.NewVault(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	got, err := resolveEffectiveEvidenceScreenshots(context.Background(), store, true)
	if err != nil || !got {
		t.Fatalf("expected fallback=true when unset: got=%v err=%v", got, err)
	}
	if err := store.SetSetting(context.Background(), storage.EvidencePreferencesSettingKey, storage.EvidencePreferences{RetainRedactedScreenshots: false}); err != nil {
		t.Fatal(err)
	}
	got, err = resolveEffectiveEvidenceScreenshots(context.Background(), store, true)
	if err != nil || got {
		t.Fatalf("expected DB evidence_preferences=false to override fallback=true: got=%v err=%v", got, err)
	}
}

func TestEnvBoolDefaultStealth(t *testing.T) {
	for value, want := range map[string]bool{"": true, "false": false, "0": false, "true": true, "off": false, " YES ": true} {
		cfg, err := config.LoadWithEnvironment("", func(key string) (string, bool) {
			if key == "ACH_BROWSER_STEALTH" {
				return value, true
			}
			return "", false
		})
		if err != nil || cfg.Browser.Stealth != want {
			t.Errorf("ACH_BROWSER_STEALTH=%q: got %t, want %t (err %v)", value, cfg.Browser.Stealth, want, err)
		}
	}
}

func TestFormatNotificationRewardPreservesUnit(t *testing.T) {
	cases := map[string]string{
		"":             "",
		"$5.00":        "$5.00",
		"5.00":         "$5.00",
		"500000 quota": "500000 quota",
		"0.125 USD":    "0.125 USD",
	}
	for in, want := range cases {
		if got := formatNotificationReward(in); got != want {
			t.Fatalf("formatNotificationReward(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanupDeprecatedAutoResidentSetting(t *testing.T) {
	vault, err := storage.NewVault(bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.SetSetting(context.Background(), "browser.auto_resident_account_ids", []int64{10, 8, 4, 2}); err != nil {
		t.Fatal(err)
	}
	cleanupDeprecatedAutoResidentSetting(context.Background(), store)
	var ids []int64
	if found, err := store.GetSetting(context.Background(), "browser.auto_resident_account_ids", &ids); err != nil || found {
		t.Fatalf("deprecated browser.auto_resident_account_ids still exists after cleanup: found=%v ids=%v err=%v", found, ids, err)
	}
}

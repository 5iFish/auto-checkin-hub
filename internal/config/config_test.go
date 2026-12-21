package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaultsAndEnvironmentOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  addr: 0.0.0.0:9000\nschedule:\n  checkin_at: '08:15'\n  jitter_minutes: 2\n  timezone: UTC\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"ACH_SERVER_ADDR":             "127.0.0.1:7070",
		"ACH_MASTER_KEY":              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"ACH_AUTH_ADMIN_PASSWORD":     "test-password",
		"ACH_SCHEDULE_JITTER_MINUTES": "7",
	}
	cfg, err := LoadWithEnvironment(path, func(key string) (string, bool) {
		value, ok := env[key]
		return value, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != "127.0.0.1:7070" || cfg.Schedule.JitterMinutes != 7 || cfg.Schedule.CheckInAt != "08:15" || len(cfg.MasterKey) != 64 {
		t.Fatal("unexpected merged YAML and environment settings")
	}
	if cfg.DataDir != "./data" || cfg.Auth.AdminPassword != "test-password" {
		t.Fatalf("defaults or environment override missing (data_dir=%q)", cfg.DataDir)
	}
}

func TestLoadRejectsUnknownFieldsAndInvalidValues(t *testing.T) {
	for name, body := range map[string]string{
		"unknown":  "server:\n  port: 9000\n",
		"address":  "server:\n  addr: nope\n",
		"port":     "server:\n  addr: localhost:70000\n",
		"schedule": "schedule:\n  checkin_at: later\n",
		"timezone": "schedule:\n  timezone: Mars/Olympus\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadWithEnvironment(path, func(string) (string, bool) { return "", false })
			if err == nil {
				t.Fatal("expected invalid configuration to fail")
			}
		})
	}
}

func TestLoadRejectsInvalidIntegerEnvironmentOverride(t *testing.T) {
	_, err := LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_SCHEDULE_JITTER_MINUTES" {
			return "many", true
		}
		return "", false
	})
	if err == nil || !strings.Contains(err.Error(), "ACH_SCHEDULE_JITTER_MINUTES") {
		t.Fatalf("expected named environment validation error, got %v", err)
	}
}

func TestPersistentBrowserAccountsAreExplicitAndValidated(t *testing.T) {
	cfg, err := LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_PERSISTENT_ACCOUNT_IDS" {
			return "8,10", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PersistentBrowserAccountIDs) != 2 || cfg.PersistentBrowserAccountIDs[0] != 8 || cfg.PersistentBrowserAccountIDs[1] != 10 {
		t.Fatalf("unexpected persistent account IDs: %v", cfg.PersistentBrowserAccountIDs)
	}
	if _, err := LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_PERSISTENT_ACCOUNT_IDS" {
			return "8,8", true
		}
		return "", false
	}); err == nil {
		t.Fatal("duplicate persistent account ID was accepted")
	}
}

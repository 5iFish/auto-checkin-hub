package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
		"unknown":   "server:\n  port: 9000\n",
		"address":   "server:\n  addr: nope\n",
		"port":      "server:\n  addr: localhost:70000\n",
		"schedule":  "schedule:\n  checkin_at: later\n",
		"timezone":  "schedule:\n  timezone: Mars/Olympus\n",
		"solver":    "solver:\n  timeout: -1s\n",
		"tokens":    "solver:\n  vlm_max_tokens: 16385\n",
		"retention": "evidence:\n  challenge_trace_retention_days: 0\n",
		"rows":      "evidence:\n  challenge_trace_max_rows: -1\n",
		"browser":   "browser:\n  persistent_account_ids: [1, 1]\n",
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

func TestRuntimeSectionsAndLegacyEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`persistent_browser_account_ids: [42]
browser:
  bin: /local/browser
  agent_browser_bin: /local/agent
  cdp_url: http://localhost:9000
  headful: true
  stealth: false
  persistent_account_ids: [3, 4]
solver:
  timeout: 4m
  vlm_timeout: 1m
  vlm_max_tokens: 4096
evidence:
  save_screenshots: true
  challenge_trace_retention_days: 3
  challenge_trace_max_rows: 50
`), 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	load := func() Config {
		t.Helper()
		cfg, err := LoadWithEnvironment(path, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := load()
	b := cfg.Browser
	if b.Binary != "/local/browser" || b.AgentBrowserBin != "/local/agent" || b.CDPURL != "http://localhost:9000" || !b.Headful || b.Stealth || !slices.Equal(b.PersistentAccountIDs, []int64{3, 4}) {
		t.Fatalf("unexpected YAML browser settings: %+v", b)
	}
	if cfg.Solver != (SolverConfig{Timeout: 4 * time.Minute, VLMTimeout: time.Minute, VLMMaxTokens: 4096}) || cfg.Evidence != (EvidenceConfig{SaveScreenshots: true, ChallengeTraceRetentionDays: 3, ChallengeTraceMaxRows: 50}) {
		t.Fatalf("unexpected YAML limits: %+v %+v", cfg.Solver, cfg.Evidence)
	}
	env = map[string]string{
		"ACH_BROWSER_BIN": "/env/chrome", "ACH_AGENT_BROWSER_BIN": "agent", "ACH_BROWSER_CDP_URL": "",
		"ACH_BROWSER_HEADFUL": "off", "ACH_BROWSER_STEALTH": "1", "ACH_BROWSER_PERSISTENT_ACCOUNT_IDS": "8, 9",
		"ACH_SOLVER_TIMEOUT": "360", "ACH_VLM_TIMEOUT": " 110s ", "ACH_VLM_MAX_TOKENS": "3072",
		"ACH_BROWSER_SAVE_SCREENSHOTS": "1", "ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS": "14", "ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS": "500",
	}
	cfg = load()
	b = cfg.Browser
	if b.Binary != "/env/chrome" || b.AgentBrowserBin != "agent" || b.CDPURL != "" || b.Headful || !b.Stealth || !slices.Equal(b.PersistentAccountIDs, []int64{8, 9}) || !slices.Equal(cfg.PersistentBrowserAccountIDs, b.PersistentAccountIDs) {
		t.Fatalf("browser overrides: %+v", b)
	}
	if cfg.Solver != (SolverConfig{Timeout: 6 * time.Minute, VLMTimeout: 110 * time.Second, VLMMaxTokens: 3072}) || cfg.Evidence != (EvidenceConfig{ChallengeTraceRetentionDays: 14, ChallengeTraceMaxRows: 500}) {
		t.Fatalf("limit overrides: %+v %+v", cfg.Solver, cfg.Evidence)
	}
	if err := os.WriteFile(path, []byte("persistent_browser_account_ids: [42]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env = map[string]string{"ACH_SOLVER_TIMEOUT": "bad", "ACH_VLM_TIMEOUT": "0", "ACH_VLM_MAX_TOKENS": "63"}
	cfg = load()
	if !slices.Equal(cfg.Browser.PersistentAccountIDs, []int64{42}) || cfg.Solver != Default().Solver {
		t.Fatal("legacy YAML or invalid environment fallback changed")
	}
}

func TestExampleConfigDefaults(t *testing.T) {
	cfg, err := LoadWithEnvironment("../../config.example.yaml", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Browser.Stealth || cfg.Browser.Headful || cfg.Solver != Default().Solver || cfg.Evidence != (EvidenceConfig{ChallengeTraceRetentionDays: 7, ChallengeTraceMaxRows: 300}) {
		t.Fatal("example does not match runtime defaults")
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

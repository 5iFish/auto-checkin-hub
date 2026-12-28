package config

import (
	"os"
	"path/filepath"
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
		"unknown":           "server:\n  port: 9000\n",
		"address":           "server:\n  addr: nope\n",
		"port":              "server:\n  addr: localhost:70000\n",
		"schedule":          "schedule:\n  checkin_at: later\n",
		"timezone":          "schedule:\n  timezone: Mars/Olympus\n",
		"solver":            "solver:\n  timeout: -1s\n",
		"tokens":            "solver:\n  vlm_max_tokens: 16385\n",
		"retention":         "evidence:\n  challenge_trace_retention_days: 0\n",
		"rows":              "evidence:\n  challenge_trace_max_rows: -1\n",
		"cdp_url":              "browser:\n  cdp_url: http://localhost:9222\n",
		"fingerprint_platform": "browser:\n  fingerprint_platform: solaris\n",
		"resident_idle_ttl":    "browser:\n  resident_idle_ttl: -1m\n",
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

func TestRuntimeSectionsCanonicalAndLegacyAliases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`browser:
  bin: /local/browser
  agent_browser_bin: /local/agent
  headful: true
  stealth: false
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
	if b.Binary != "/local/browser" || b.DeprecatedAgentBrowserBin != "" || !b.Headful || b.Stealth {
		t.Fatalf("unexpected YAML browser settings: %+v", b)
	}
	if cfg.Solver != (SolverConfig{Timeout: 4 * time.Minute, VLMTimeout: time.Minute, VLMMaxTokens: 4096}) || cfg.Evidence != (EvidenceConfig{SaveScreenshots: true, ChallengeTraceRetentionDays: 3, ChallengeTraceMaxRows: 50}) {
		t.Fatalf("unexpected YAML limits: %+v %+v", cfg.Solver, cfg.Evidence)
	}

	// Legacy alias env vars remain supported (and deprecated agent-browser envs warn and are ignored without failing startup).
	env = map[string]string{
		"ACH_BROWSER_BIN": "/env/chrome", "ACH_AGENT_BROWSER_BIN": "legacy-agent",
		"ACH_BROWSER_HEADFUL": "off", "ACH_BROWSER_STEALTH": "1",
		"ACH_SOLVER_TIMEOUT": "360", "ACH_VLM_TIMEOUT": " 110s ", "ACH_VLM_MAX_TOKENS": "3072",
		"ACH_BROWSER_SAVE_SCREENSHOTS": "1", "ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS": "14", "ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS": "500",
	}
	cfg = load()
	b = cfg.Browser
	if b.Binary != "/env/chrome" || b.DeprecatedAgentBrowserBin != "" || b.Headful || !b.Stealth {
		t.Fatalf("legacy alias browser overrides: %+v", b)
	}
	if cfg.Solver != (SolverConfig{Timeout: 6 * time.Minute, VLMTimeout: 110 * time.Second, VLMMaxTokens: 3072}) || cfg.Evidence != (EvidenceConfig{SaveScreenshots: true, ChallengeTraceRetentionDays: 14, ChallengeTraceMaxRows: 500}) {
		t.Fatalf("legacy alias limit overrides: %+v %+v", cfg.Solver, cfg.Evidence)
	}

	// Canonical env vars take precedence over legacy aliases when both are set.
	env = map[string]string{
		"ACH_BROWSER_AGENT_BIN":         "canonical-agent",
		"ACH_AGENT_BROWSER_BIN":         "legacy-agent",
		"ACH_SOLVER_VLM_TIMEOUT":        "45s",
		"ACH_VLM_TIMEOUT":               "110s",
		"ACH_SOLVER_VLM_MAX_TOKENS":     "4096",
		"ACH_VLM_MAX_TOKENS":            "3072",
		"ACH_EVIDENCE_SAVE_SCREENSHOTS": "false",
		"ACH_BROWSER_SAVE_SCREENSHOTS":  "true",
	}
	cfg = load()
	if cfg.Browser.DeprecatedAgentBrowserBin != "" || cfg.Solver.VLMTimeout != 45*time.Second || cfg.Solver.VLMMaxTokens != 4096 || cfg.Evidence.SaveScreenshots {
		t.Fatalf("canonical env vars did not override legacy aliases: browser=%+v solver=%+v evidence=%+v", cfg.Browser, cfg.Solver, cfg.Evidence)
	}
}

func TestBooleanEnvironmentParsingAndFailFast(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"1", true}, {"true", true}, {"TRUE", true}, {"Yes", true}, {"on", true},
		{"0", false}, {"false", false}, {"FALSE", false}, {"No", false}, {"off", false},
	} {
		cfg, err := LoadWithEnvironment("", func(key string) (string, bool) {
			if key == "ACH_EVIDENCE_SAVE_SCREENSHOTS" {
				return tc.raw, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("raw=%q returned unexpected error: %v", tc.raw, err)
		}
		if cfg.Evidence.SaveScreenshots != tc.want {
			t.Fatalf("raw=%q got %v, want %v", tc.raw, cfg.Evidence.SaveScreenshots, tc.want)
		}
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"ACH_EVIDENCE_SAVE_SCREENSHOTS", "maybe"},
		{"ACH_BROWSER_SAVE_SCREENSHOTS", "invalid"},
		{"ACH_BROWSER_HEADFUL", "yep"},
		{"ACH_BROWSER_STEALTH", "nope"},
		{"ACH_BROWSER_DISABLE_GPU", "maybe"},
		{"ACH_SOLVER_TIMEOUT", "bad"},
		{"ACH_SOLVER_VLM_TIMEOUT", "0"},
		{"ACH_VLM_TIMEOUT", "-5s"},
		{"ACH_SOLVER_VLM_MAX_TOKENS", "63"},
		{"ACH_VLM_MAX_TOKENS", "abc"},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS", "0"},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS", "-1"},
		{"ACH_BROWSER_RESIDENT_IDLE_TTL", "-5s"},
		{"ACH_BROWSER_RESIDENT_IDLE_TTL", "bad"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			_, err := LoadWithEnvironment("", func(key string) (string, bool) {
				if key == tc.key {
					return tc.val, true
				}
				return "", false
			})
			if err == nil {
				t.Fatalf("expected %s=%q to fail fast", tc.key, tc.val)
			}
		})
	}
}

func TestDeprecatedCDPURLFailsFastAndPersistentAccountsAreIgnored(t *testing.T) {
	// Non-empty ACH_BROWSER_CDP_URL must fail fast.
	if _, err := LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_CDP_URL" {
			return "http://127.0.0.1:9222", true
		}
		return "", false
	}); err == nil || !strings.Contains(err.Error(), "cdp_url") {
		t.Fatalf("expected fail-fast error for ACH_BROWSER_CDP_URL, got %v", err)
	}

	// Empty ACH_BROWSER_CDP_URL is tolerated (e.g. from legacy .env or compose defaults).
	if _, err := LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_CDP_URL" {
			return "   ", true
		}
		return "", false
	}); err != nil {
		t.Fatalf("empty ACH_BROWSER_CDP_URL should be tolerated, got %v", err)
	}

	// Static persistent account config in YAML or env is deprecated and ignored without error.
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("persistent_browser_account_ids: [42]\nbrowser:\n  persistent_account_ids: [3, 4]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithEnvironment(path, func(key string) (string, bool) {
		if key == "ACH_BROWSER_PERSISTENT_ACCOUNT_IDS" {
			return "8,10", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("deprecated persistent account config should warn and ignore, got error: %v", err)
	}
	if len(cfg.Browser.PersistentAccountIDs) != 0 || len(cfg.PersistentBrowserAccountIDs) != 0 {
		t.Fatalf("deprecated persistent account IDs must be cleared, got browser=%v top=%v", cfg.Browser.PersistentAccountIDs, cfg.PersistentBrowserAccountIDs)
	}
}

func TestResidentIdleTTLConfiguration(t *testing.T) {
	// Default is 15m.
	cfg, err := LoadWithEnvironment("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.ResidentIdleTTL != 15*time.Minute {
		t.Fatalf("default ResidentIdleTTL = %s, want 15m", cfg.Browser.ResidentIdleTTL)
	}

	// YAML override including 0 (disabled).
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("browser:\n  resident_idle_ttl: 0s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWithEnvironment(path, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("resident_idle_ttl=0s should be allowed: %v", err)
	}
	if cfg.Browser.ResidentIdleTTL != 0 {
		t.Fatalf("YAML 0s ResidentIdleTTL = %s, want 0", cfg.Browser.ResidentIdleTTL)
	}

	// Env override: duration, whole seconds, and 0.
	for raw, want := range map[string]time.Duration{
		"10m": 10 * time.Minute,
		"300": 5 * time.Minute,
		"0":   0,
		"0s":  0,
	} {
		cfg, err = LoadWithEnvironment("", func(key string) (string, bool) {
			if key == "ACH_BROWSER_RESIDENT_IDLE_TTL" {
				return raw, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("ACH_BROWSER_RESIDENT_IDLE_TTL=%q failed: %v", raw, err)
		}
		if cfg.Browser.ResidentIdleTTL != want {
			t.Fatalf("ACH_BROWSER_RESIDENT_IDLE_TTL=%q got %s, want %s", raw, cfg.Browser.ResidentIdleTTL, want)
		}
	}
}

func TestExampleConfigDefaults(t *testing.T) {
	cfg, err := LoadWithEnvironment("../../config.example.yaml", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Browser.Stealth || cfg.Browser.Headful || cfg.Browser.DisableGPU || cfg.Browser.ResidentIdleTTL != DefaultResidentIdleTTL || cfg.Solver != Default().Solver || cfg.Evidence != (EvidenceConfig{ChallengeTraceRetentionDays: 7, ChallengeTraceMaxRows: 300}) {
		t.Fatal("example does not match runtime defaults")
	}
	if cfg.Schedule.MinSpacingMinutes != 15 || cfg.Schedule.WAFMaxDailyRetries != 3 || cfg.Schedule.WAFRetryDelaysMinutes != [3]int{15, 30, 60} {
		t.Fatalf("example schedule spacing/WAF defaults missing: %+v", cfg.Schedule)
	}
}

func TestScheduleSpacingAndWAFRetryConfiguration(t *testing.T) {
	// Legacy YAML without the new keys keeps defaults (backward compatible).
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("schedule:\n  checkin_at: '10:00'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithEnvironment(path, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Schedule.MinSpacingMinutes != DefaultScheduleMinSpacingMinutes || cfg.Schedule.WAFMaxDailyRetries != DefaultWAFMaxDailyRetries || cfg.Schedule.WAFRetryDelaysMinutes != [3]int{15, 30, 60} {
		t.Fatalf("legacy schedule config lost defaults: %+v", cfg.Schedule)
	}

	// YAML and env overrides.
	path = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("schedule:\n  min_spacing_minutes: 20\n  waf_retry_delays_minutes: [10, 25, 30]\n  waf_max_daily_retries: 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWithEnvironment(path, func(key string) (string, bool) {
		if key == "ACH_SCHEDULE_MIN_SPACING_MINUTES" {
			return "30", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Schedule.MinSpacingMinutes != 30 || cfg.Schedule.WAFMaxDailyRetries != 2 || cfg.Schedule.WAFRetryDelaysMinutes != [3]int{10, 25, 30} {
		t.Fatalf("schedule spacing/WAF overrides not applied: %+v", cfg.Schedule)
	}

	for _, tc := range []struct{ key, val string }{
		{"ACH_SCHEDULE_MIN_SPACING_MINUTES", "-1"},
		{"ACH_SCHEDULE_MIN_SPACING_MINUTES", "abc"},
		{"ACH_SCHEDULE_WAF_MAX_DAILY_RETRIES", "-2"},
	} {
		_, err := LoadWithEnvironment("", func(key string) (string, bool) {
			if key == tc.key {
				return tc.val, true
			}
			return "", false
		})
		if err == nil {
			t.Fatalf("expected %s=%q to fail fast", tc.key, tc.val)
		}
	}
}

func TestBrowserFingerprintPlatformConfigAndEnv(t *testing.T) {
	cfg, err := LoadWithEnvironment("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.FingerprintPlatform != "" {
		t.Fatalf("expected empty default fingerprint_platform, got %q", cfg.Browser.FingerprintPlatform)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("browser:\n  fingerprint_platform: ' MacOS '\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWithEnvironment(path, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.FingerprintPlatform != "macos" {
		t.Fatalf("expected normalized macos from YAML, got %q", cfg.Browser.FingerprintPlatform)
	}

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"OFF", "off"},
		{" windows ", "windows"},
		{"Linux", "linux"},
		{"", ""},
	} {
		cfg, err = LoadWithEnvironment(path, func(key string) (string, bool) {
			if key == "ACH_BROWSER_FINGERPRINT_PLATFORM" {
				return tc.raw, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("env=%q unexpected error: %v", tc.raw, err)
		}
		if cfg.Browser.FingerprintPlatform != tc.want {
			t.Fatalf("env=%q got %q, want %q", tc.raw, cfg.Browser.FingerprintPlatform, tc.want)
		}
	}

	_, err = LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_FINGERPRINT_PLATFORM" {
			return "android", true
		}
		return "", false
	})
	if err == nil || !strings.Contains(err.Error(), "ACH_BROWSER_FINGERPRINT_PLATFORM") {
		t.Fatalf("expected invalid ACH_BROWSER_FINGERPRINT_PLATFORM error, got %v", err)
	}
}

func TestBrowserDisableGPUConfigAndEnv(t *testing.T) {
	// Default must be false so non-low-memory hosts keep CloakBrowser WebGL spoofing untouched.
	cfg, err := LoadWithEnvironment("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.DisableGPU {
		t.Fatal("expected default Browser.DisableGPU to be false")
	}

	// YAML override: browser.disable_gpu: true.
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("browser:\n  disable_gpu: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWithEnvironment(path, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Browser.DisableGPU {
		t.Fatal("expected YAML browser.disable_gpu=true to enable DisableGPU")
	}

	// Env override: true/false variants override YAML.
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"1", true}, {"true", true}, {"TRUE", true}, {"yes", true}, {"on", true},
		{"0", false}, {"false", false}, {"FALSE", false}, {"no", false}, {"off", false},
	} {
		cfg, err = LoadWithEnvironment(path, func(key string) (string, bool) {
			if key == "ACH_BROWSER_DISABLE_GPU" {
				return tc.raw, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("ACH_BROWSER_DISABLE_GPU=%q unexpected error: %v", tc.raw, err)
		}
		if cfg.Browser.DisableGPU != tc.want {
			t.Fatalf("ACH_BROWSER_DISABLE_GPU=%q got %v, want %v", tc.raw, cfg.Browser.DisableGPU, tc.want)
		}
	}

	// Invalid value must fail fast with variable name.
	_, err = LoadWithEnvironment("", func(key string) (string, bool) {
		if key == "ACH_BROWSER_DISABLE_GPU" {
			return "auto", true
		}
		return "", false
	})
	if err == nil || !strings.Contains(err.Error(), "ACH_BROWSER_DISABLE_GPU") {
		t.Fatalf("expected invalid ACH_BROWSER_DISABLE_GPU error, got %v", err)
	}
}

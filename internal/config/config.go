package config

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config contains the runtime configuration. Environment variables use the ACH_ prefix.
type Config struct {
	Server    ServerConfig   `yaml:"server"`
	DataDir   string         `yaml:"data_dir"`
	MasterKey string         `yaml:"master_key,omitempty"`
	Auth      AuthConfig     `yaml:"auth"`
	Schedule  ScheduleConfig `yaml:"schedule"`
	Browser   BrowserConfig  `yaml:"browser"`
	Solver    SolverConfig   `yaml:"solver"`
	Evidence  EvidenceConfig `yaml:"evidence"`

	// Deprecated and ignored: static persistent browser account IDs are no longer active.
	// Kept only so existing YAML files do not fail KnownFields decoding.
	PersistentBrowserAccountIDs []int64 `yaml:"persistent_browser_account_ids,omitempty"`
}

type ServerConfig struct {
	Addr string `yaml:"addr"`
}

type AuthConfig struct {
	AdminToken    string `yaml:"admin_token,omitempty"`
	AdminPassword string `yaml:"admin_password,omitempty"`
}

type ScheduleConfig struct {
	CheckInAt     string `yaml:"checkin_at" json:"checkin_at"`
	JitterMinutes int    `yaml:"jitter_minutes" json:"jitter_minutes"`
	Timezone      string `yaml:"timezone" json:"timezone"`
	// MinSpacingMinutes prevents accounts sharing a site and proxy egress from
	// being planned back-to-back. Zero uses the safe default of 15 minutes.
	MinSpacingMinutes int `yaml:"min_spacing_minutes,omitempty" json:"min_spacing_minutes,omitempty"`
	// WAFRetryDelaysMinutes is the per-account daily Aliyun WAF cooling ladder.
	// Zero uses 15, 30, 60 minutes; WAFMaxDailyRetries defaults to three.
	WAFRetryDelaysMinutes [3]int `yaml:"waf_retry_delays_minutes,omitempty" json:"waf_retry_delays_minutes,omitempty"`
	WAFMaxDailyRetries    int    `yaml:"waf_max_daily_retries,omitempty" json:"waf_max_daily_retries,omitempty"`
}

type BrowserConfig struct {
	Binary string `yaml:"bin"`
	// Deprecated and ignored: native go-rod CDP replaced external agent-browser CLI.
	// Kept only so existing YAML files do not fail KnownFields decoding.
	DeprecatedAgentBrowserBin string `yaml:"agent_browser_bin,omitempty"`
	// Deprecated and rejected when non-empty: remote shared CDP is no longer supported.
	CDPURL  string `yaml:"cdp_url,omitempty"`
	Headful bool `yaml:"headful"`
	Stealth bool `yaml:"stealth"`
	// DisableGPU appends --disable-gpu and --disable-software-rasterizer to
	// Chromium launches to reduce memory pressure on low-RAM hosts.
	// Defaults to false so standard hosts keep CloakBrowser WebGL spoofing intact.
	DisableGPU bool `yaml:"disable_gpu"`
	// FingerprintPlatform controls CloakBrowser --fingerprint-platform injection.
	// Empty ("") auto-maps Linux/Windows -> "windows" and macOS -> "macos";
	// "off" disables --fingerprint* flag injection for instant rollback to standard Chromium.
	FingerprintPlatform string `yaml:"fingerprint_platform,omitempty"`
	// ResidentIdleTTL controls automatic shutdown of idle promoted resident
	// browser sessions (0 disables idle reaping; negative values fail fast).
	ResidentIdleTTL time.Duration `yaml:"resident_idle_ttl"`
	// Deprecated and ignored: resident sessions are promoted automatically on auth/WAF blocks.
	PersistentAccountIDs []int64 `yaml:"persistent_account_ids,omitempty"`
}

const (
	MinVLMMaxTokens                  = 64
	MaxVLMMaxTokens                  = 16384
	DefaultVLMMaxTokens              = 2048
	DefaultResidentIdleTTL           = 15 * time.Minute
	DefaultScheduleMinSpacingMinutes = 15
	DefaultWAFMaxDailyRetries        = 3
)

func NormalizeSchedule(value ScheduleConfig) ScheduleConfig {
	return value.WithLimitsFrom(ScheduleConfig{MinSpacingMinutes: DefaultScheduleMinSpacingMinutes, WAFMaxDailyRetries: DefaultWAFMaxDailyRetries, WAFRetryDelaysMinutes: [3]int{15, 30, 60}})
}

// WithLimitsFrom preserves limits omitted by older saved settings and clients.
func (value ScheduleConfig) WithLimitsFrom(base ScheduleConfig) ScheduleConfig {
	if value.MinSpacingMinutes == 0 {
		value.MinSpacingMinutes = base.MinSpacingMinutes
	}
	if value.WAFMaxDailyRetries == 0 {
		value.WAFMaxDailyRetries = base.WAFMaxDailyRetries
	}
	if value.WAFRetryDelaysMinutes == [3]int{} {
		value.WAFRetryDelaysMinutes = base.WAFRetryDelaysMinutes
	}
	return value
}

func (value ScheduleConfig) ValidateLimits() error {
	if value.MinSpacingMinutes < 0 || value.MinSpacingMinutes > 1440 {
		return errors.New("schedule.min_spacing_minutes must be between 0 and 1440")
	}
	if value.WAFMaxDailyRetries < 0 {
		return errors.New("schedule.waf_max_daily_retries must be non-negative")
	}
	for _, minutes := range value.WAFRetryDelaysMinutes {
		if minutes <= 0 || minutes > 1440 {
			return errors.New("schedule.waf_retry_delays_minutes must contain three values between 1 and 1440")
		}
	}
	return nil
}

type SolverConfig struct {
	Timeout      time.Duration `yaml:"timeout"`
	VLMTimeout   time.Duration `yaml:"vlm_timeout"`
	VLMMaxTokens int           `yaml:"vlm_max_tokens"`
}

type EvidenceConfig struct {
	SaveScreenshots             bool `yaml:"save_screenshots"`
	ChallengeTraceRetentionDays int  `yaml:"challenge_trace_retention_days"`
	ChallengeTraceMaxRows       int  `yaml:"challenge_trace_max_rows"`
}

func Default() Config {
	return Config{
		Server:   ServerConfig{Addr: "127.0.0.1:8080"},
		DataDir:  "./data",
		Schedule: NormalizeSchedule(ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 10, Timezone: "Asia/Shanghai"}),
		Browser:  BrowserConfig{Stealth: true, ResidentIdleTTL: DefaultResidentIdleTTL},
		Solver:   SolverConfig{Timeout: 5 * time.Minute, VLMTimeout: 90 * time.Second, VLMMaxTokens: DefaultVLMMaxTokens},
		Evidence: EvidenceConfig{ChallengeTraceRetentionDays: 7, ChallengeTraceMaxRows: 300},
	}
}

// Load reads an optional YAML file, applies ACH_* overrides, and validates the result.
func Load(path string) (Config, error) {
	return LoadWithEnvironment(path, os.LookupEnv)
}

// LoadWithEnvironment is useful for embedding and tests that need an isolated environment.
func LoadWithEnvironment(path string, lookup func(string) (string, bool)) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		if err == nil {
			decoder := yaml.NewDecoder(strings.NewReader(string(data)))
			decoder.KnownFields(true)
			if err := decoder.Decode(&cfg); err != nil {
				return Config{}, fmt.Errorf("decode config: %w", err)
			}
		}
	}
	if strings.TrimSpace(cfg.Browser.DeprecatedAgentBrowserBin) != "" {
		log.Printf("config deprecation warning: browser.agent_browser_bin is deprecated and ignored; native go-rod CDP engine is always used")
		cfg.Browser.DeprecatedAgentBrowserBin = ""
	}
	if len(cfg.Browser.PersistentAccountIDs) > 0 || len(cfg.PersistentBrowserAccountIDs) > 0 {
		log.Printf("config deprecation warning: browser.persistent_account_ids / persistent_browser_account_ids is deprecated and ignored; resident browser sessions are promoted automatically when blocked")
		cfg.Browser.PersistentAccountIDs = nil
		cfg.PersistentBrowserAccountIDs = nil
	}
	if err := cfg.applyEnvironment(lookup); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func lookupEnvWithAlias(lookup func(string) (string, bool), canonical, legacy string) (value, key string, ok bool) {
	legacyVal, hasLegacy := lookup(legacy)
	if hasLegacy && strings.TrimSpace(legacyVal) != "" {
		log.Printf("config deprecation warning: %s is deprecated; use %s instead", legacy, canonical)
	}
	if val, hasCanonical := lookup(canonical); hasCanonical && strings.TrimSpace(val) != "" {
		return val, canonical, true
	}
	if hasLegacy && strings.TrimSpace(legacyVal) != "" {
		return legacyVal, legacy, true
	}
	return "", "", false
}

func parseBoolEnv(key, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean (true/false/1/0/yes/no/on/off), got %q", key, raw)
	}
}

func parseIntEnv(key, raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	return n, nil
}

func parseDurationEnv(key, raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if _, err := strconv.Atoi(trimmed); err == nil {
		trimmed += "s"
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration or whole seconds: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}

func parseNonNegativeDurationEnv(key, raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if _, err := strconv.Atoi(trimmed); err == nil {
		trimmed += "s"
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration or whole seconds: %w", key, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s must be a non-negative duration", key)
	}
	return d, nil
}

func (c *Config) applyEnvironment(lookup func(string) (string, bool)) error {
	setString := func(key string, dst *string) {
		if value, ok := lookup(key); ok {
			*dst = value
		}
	}
	setString("ACH_SERVER_ADDR", &c.Server.Addr)
	setString("ACH_DATA_DIR", &c.DataDir)
	setString("ACH_MASTER_KEY", &c.MasterKey)
	setString("ACH_AUTH_ADMIN_TOKEN", &c.Auth.AdminToken)
	setString("ACH_AUTH_ADMIN_PASSWORD", &c.Auth.AdminPassword)
	setString("ACH_SCHEDULE_CHECKIN_AT", &c.Schedule.CheckInAt)
	setString("ACH_SCHEDULE_TIMEZONE", &c.Schedule.Timezone)
	if raw, ok := lookup("ACH_SCHEDULE_MIN_SPACING_MINUTES"); ok && strings.TrimSpace(raw) != "" {
		n, err := parseIntEnv("ACH_SCHEDULE_MIN_SPACING_MINUTES", raw)
		if err != nil {
			return err
		}
		c.Schedule.MinSpacingMinutes = n
	}
	if raw, ok := lookup("ACH_SCHEDULE_WAF_MAX_DAILY_RETRIES"); ok && strings.TrimSpace(raw) != "" {
		n, err := parseIntEnv("ACH_SCHEDULE_WAF_MAX_DAILY_RETRIES", raw)
		if err != nil {
			return err
		}
		c.Schedule.WAFMaxDailyRetries = n
	}
	setString("ACH_BROWSER_BIN", &c.Browser.Binary)
	setString("ACH_BROWSER_FINGERPRINT_PLATFORM", &c.Browser.FingerprintPlatform)
	c.Browser.FingerprintPlatform = strings.ToLower(strings.TrimSpace(c.Browser.FingerprintPlatform))
	if value, ok := lookup("ACH_BROWSER_CDP_URL"); ok {
		c.Browser.CDPURL = value
	}
	for _, key := range []string{"ACH_BROWSER_AGENT_BIN", "ACH_AGENT_BROWSER_BIN"} {
		if value, ok := lookup(key); ok && strings.TrimSpace(value) != "" {
			log.Printf("config deprecation warning: %s is deprecated and ignored; native go-rod CDP engine is always used", key)
		}
	}
	if value, ok := lookup("ACH_BROWSER_PERSISTENT_ACCOUNT_IDS"); ok && strings.TrimSpace(value) != "" {
		log.Printf("config deprecation warning: ACH_BROWSER_PERSISTENT_ACCOUNT_IDS is deprecated and ignored; resident browser sessions are promoted automatically when blocked")
	}

	setBool := func(key string, dst *bool) error {
		value, ok := lookup(key)
		if !ok || strings.TrimSpace(value) == "" {
			return nil
		}
		parsed, err := parseBoolEnv(key, value)
		if err != nil {
			return err
		}
		*dst = parsed
		return nil
	}
	if err := setBool("ACH_BROWSER_HEADFUL", &c.Browser.Headful); err != nil {
		return err
	}
	if err := setBool("ACH_BROWSER_STEALTH", &c.Browser.Stealth); err != nil {
		return err
	}
	if err := setBool("ACH_BROWSER_DISABLE_GPU", &c.Browser.DisableGPU); err != nil {
		return err
	}
	if raw, ok := lookup("ACH_BROWSER_RESIDENT_IDLE_TTL"); ok && strings.TrimSpace(raw) != "" {
		d, err := parseNonNegativeDurationEnv("ACH_BROWSER_RESIDENT_IDLE_TTL", raw)
		if err != nil {
			return err
		}
		c.Browser.ResidentIdleTTL = d
	}
	if raw, key, ok := lookupEnvWithAlias(lookup, "ACH_EVIDENCE_SAVE_SCREENSHOTS", "ACH_BROWSER_SAVE_SCREENSHOTS"); ok {
		parsed, err := parseBoolEnv(key, raw)
		if err != nil {
			return err
		}
		c.Evidence.SaveScreenshots = parsed
	}

	if raw, ok := lookup("ACH_SOLVER_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		d, err := parseDurationEnv("ACH_SOLVER_TIMEOUT", raw)
		if err != nil {
			return err
		}
		c.Solver.Timeout = d
	}
	if raw, key, ok := lookupEnvWithAlias(lookup, "ACH_SOLVER_VLM_TIMEOUT", "ACH_VLM_TIMEOUT"); ok {
		d, err := parseDurationEnv(key, raw)
		if err != nil {
			return err
		}
		c.Solver.VLMTimeout = d
	}
	if raw, key, ok := lookupEnvWithAlias(lookup, "ACH_SOLVER_VLM_MAX_TOKENS", "ACH_VLM_MAX_TOKENS"); ok {
		n, err := parseIntEnv(key, raw)
		if err != nil {
			return err
		}
		c.Solver.VLMMaxTokens = n
	}

	for _, setting := range []struct {
		key string
		dst *int
	}{
		{"ACH_SCHEDULE_JITTER_MINUTES", &c.Schedule.JitterMinutes},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS", &c.Evidence.ChallengeTraceRetentionDays},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS", &c.Evidence.ChallengeTraceMaxRows},
	} {
		if raw, ok := lookup(setting.key); ok && strings.TrimSpace(raw) != "" {
			n, err := parseIntEnv(setting.key, raw)
			if err != nil {
				return err
			}
			*setting.dst = n
		}
	}
	return nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.Server.Addr) == "" {
		return errors.New("server.addr is required")
	}
	_, port, err := net.SplitHostPort(c.Server.Addr)
	if err != nil {
		return fmt.Errorf("server.addr must be host:port: %w", err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("server.addr port must be an integer between 1 and 65535")
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data_dir is required")
	}
	if strings.TrimSpace(c.Browser.CDPURL) != "" {
		return errors.New("browser.cdp_url (ACH_BROWSER_CDP_URL) is no longer supported; remove it and use local Chromium")
	}
	switch strings.ToLower(strings.TrimSpace(c.Browser.FingerprintPlatform)) {
	case "", "off", "windows", "macos", "linux":
	default:
		return fmt.Errorf("browser.fingerprint_platform (ACH_BROWSER_FINGERPRINT_PLATFORM) must be one of \"\", \"off\", \"windows\", \"macos\", or \"linux\", got %q", c.Browser.FingerprintPlatform)
	}
	if c.Browser.ResidentIdleTTL < 0 {
		return errors.New("browser.resident_idle_ttl must be a non-negative duration")
	}
	if _, err := time.Parse("15:04", c.Schedule.CheckInAt); err != nil {
		return fmt.Errorf("schedule.checkin_at must use HH:MM: %w", err)
	}
	if err := c.Schedule.ValidateLimits(); err != nil {
		return err
	}
	if c.Schedule.JitterMinutes < 0 || c.Schedule.JitterMinutes > 1440 {
		return errors.New("schedule.jitter_minutes must be between 0 and 1440")
	}
	if c.Evidence.ChallengeTraceRetentionDays < 1 || c.Evidence.ChallengeTraceRetentionDays > 3650 {
		return errors.New("evidence.challenge_trace_retention_days must be between 1 and 3650")
	}
	if c.Evidence.ChallengeTraceMaxRows < 1 || c.Evidence.ChallengeTraceMaxRows > 1000000 {
		return errors.New("evidence.challenge_trace_max_rows must be between 1 and 1000000")
	}
	if _, err := time.LoadLocation(c.Schedule.Timezone); err != nil {
		return fmt.Errorf("invalid schedule.timezone: %w", err)
	}
	if c.Solver.Timeout <= 0 || c.Solver.VLMTimeout <= 0 {
		return errors.New("solver.timeout and solver.vlm_timeout must be positive durations")
	}
	if c.Solver.VLMMaxTokens < MinVLMMaxTokens || c.Solver.VLMMaxTokens > MaxVLMMaxTokens {
		return fmt.Errorf("solver.vlm_max_tokens must be between %d and %d", MinVLMMaxTokens, MaxVLMMaxTokens)
	}
	return nil
}

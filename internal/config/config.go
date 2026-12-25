package config

import (
	"errors"
	"fmt"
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

	// Legacy alias for browser.persistent_account_ids.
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
}

type BrowserConfig struct {
	Binary               string  `yaml:"bin"`
	AgentBrowserBin      string  `yaml:"agent_browser_bin"`
	CDPURL               string  `yaml:"cdp_url"`
	Headful              bool    `yaml:"headful"`
	Stealth              bool    `yaml:"stealth"`
	PersistentAccountIDs []int64 `yaml:"persistent_account_ids,omitempty"`
}

const (
	MinVLMMaxTokens     = 64
	MaxVLMMaxTokens     = 16384
	DefaultVLMMaxTokens = 2048
)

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
		Schedule: ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 10, Timezone: "Asia/Shanghai"},
		Browser:  BrowserConfig{Stealth: true},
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
	if cfg.Browser.PersistentAccountIDs == nil {
		cfg.Browser.PersistentAccountIDs = cfg.PersistentBrowserAccountIDs
	}
	if err := cfg.applyEnvironment(lookup); err != nil {
		return Config{}, err
	}
	cfg.PersistentBrowserAccountIDs = cfg.Browser.PersistentAccountIDs
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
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
	setString("ACH_BROWSER_BIN", &c.Browser.Binary)
	setString("ACH_BROWSER_CDP_URL", &c.Browser.CDPURL)
	setString("ACH_AGENT_BROWSER_BIN", &c.Browser.AgentBrowserBin)
	setBool := func(key string, dst *bool) {
		value, ok := lookup(key)
		if !ok {
			return
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "on":
			*dst = true
		case "0", "false", "no", "off":
			*dst = false
		}
	}
	setBool("ACH_BROWSER_HEADFUL", &c.Browser.Headful)
	setBool("ACH_BROWSER_STEALTH", &c.Browser.Stealth)
	// Saving evidence has always required an explicit, literal true.
	if v, ok := lookup("ACH_BROWSER_SAVE_SCREENSHOTS"); ok {
		c.Evidence.SaveScreenshots = v == "true"
	}
	c.Solver.applyEnvironment(lookup)
	for _, setting := range []struct {
		key string
		dst *int
	}{
		{"ACH_SCHEDULE_JITTER_MINUTES", &c.Schedule.JitterMinutes},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS", &c.Evidence.ChallengeTraceRetentionDays},
		{"ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS", &c.Evidence.ChallengeTraceMaxRows},
	} {
		if raw, ok := lookup(setting.key); ok {
			n, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%s must be an integer: %w", setting.key, err)
			}
			*setting.dst = n
		}
	}
	if value, ok := lookup("ACH_BROWSER_PERSISTENT_ACCOUNT_IDS"); ok {
		c.Browser.PersistentAccountIDs = nil
		for _, raw := range strings.Split(value, ",") {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil {
				return fmt.Errorf("ACH_BROWSER_PERSISTENT_ACCOUNT_IDS must be comma-separated positive integers: %w", err)
			}
			c.Browser.PersistentAccountIDs = append(c.Browser.PersistentAccountIDs, id)
		}
	}
	return nil
}

// SolverEnvironment preserves the standalone solver and LLM constructors' env overrides.
func SolverEnvironment() SolverConfig {
	var s SolverConfig
	s.applyEnvironment(os.LookupEnv)
	return s
}

func (s *SolverConfig) applyEnvironment(lookup func(string) (string, bool)) {
	// Legacy timeouts accept Go durations or whole seconds. Invalid overrides are ignored.
	setDuration := func(key string, dst *time.Duration) {
		raw, ok := lookup(key)
		if !ok {
			return
		}
		raw = strings.TrimSpace(raw)
		if _, err := strconv.Atoi(raw); err == nil {
			raw += "s"
		}
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			*dst = d
		}
	}
	setDuration("ACH_SOLVER_TIMEOUT", &s.Timeout)
	setDuration("ACH_VLM_TIMEOUT", &s.VLMTimeout)
	if raw, ok := lookup("ACH_VLM_MAX_TOKENS"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n >= MinVLMMaxTokens && n <= MaxVLMMaxTokens {
			s.VLMMaxTokens = n
		}
	}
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
	if _, err := time.Parse("15:04", c.Schedule.CheckInAt); err != nil {
		return fmt.Errorf("schedule.checkin_at must use HH:MM: %w", err)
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
	ids := c.Browser.PersistentAccountIDs
	if ids == nil {
		ids = c.PersistentBrowserAccountIDs
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return errors.New("persistent_browser_account_ids must contain unique positive account IDs")
		}
		seen[id] = true
	}
	return nil
}

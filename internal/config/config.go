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
	Server                      ServerConfig   `yaml:"server"`
	DataDir                     string         `yaml:"data_dir"`
	MasterKey                   string         `yaml:"master_key,omitempty"`
	Auth                        AuthConfig     `yaml:"auth"`
	Schedule                    ScheduleConfig `yaml:"schedule"`
	Evidence                    EvidenceConfig `yaml:"evidence"`
	PersistentBrowserAccountIDs []int64        `yaml:"persistent_browser_account_ids,omitempty"`
}

type ServerConfig struct {
	Addr string `yaml:"addr"`
}

type AuthConfig struct {
	AdminToken    string `yaml:"admin_token,omitempty"`
	AdminPassword string `yaml:"admin_password,omitempty"`
}

type ScheduleConfig struct {
	CheckInAt     string `yaml:"checkin_at"`
	JitterMinutes int    `yaml:"jitter_minutes"`
	Timezone      string `yaml:"timezone"`
}

type EvidenceConfig struct {
	ChallengeTraceRetentionDays int `yaml:"challenge_trace_retention_days"`
	ChallengeTraceMaxRows       int `yaml:"challenge_trace_max_rows"`
}

func Default() Config {
	return Config{
		Server:   ServerConfig{Addr: "127.0.0.1:8080"},
		DataDir:  "./data",
		Schedule: ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 10, Timezone: "Asia/Shanghai"},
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
	if err := cfg.applyEnvironment(lookup); err != nil {
		return Config{}, err
	}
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
	if value, ok := lookup("ACH_SCHEDULE_JITTER_MINUTES"); ok {
		minutes, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ACH_SCHEDULE_JITTER_MINUTES must be an integer: %w", err)
		}
		c.Schedule.JitterMinutes = minutes
	}
	if value, ok := lookup("ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS"); ok {
		days, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS must be an integer: %w", err)
		}
		c.Evidence.ChallengeTraceRetentionDays = days
	}
	if value, ok := lookup("ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS"); ok {
		rows, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS must be an integer: %w", err)
		}
		c.Evidence.ChallengeTraceMaxRows = rows
	}
	if value, ok := lookup("ACH_BROWSER_PERSISTENT_ACCOUNT_IDS"); ok {
		c.PersistentBrowserAccountIDs = nil
		for _, raw := range strings.Split(value, ",") {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil {
				return fmt.Errorf("ACH_BROWSER_PERSISTENT_ACCOUNT_IDS must be comma-separated positive integers: %w", err)
			}
			c.PersistentBrowserAccountIDs = append(c.PersistentBrowserAccountIDs, id)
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
	seen := map[int64]bool{}
	for _, id := range c.PersistentBrowserAccountIDs {
		if id <= 0 || seen[id] {
			return errors.New("persistent_browser_account_ids must contain unique positive account IDs")
		}
		seen[id] = true
	}
	return nil
}

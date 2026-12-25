package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

const proxyFailureThreshold = 3

type LLMProvider struct {
	ID           int64          `json:"id,omitempty"`
	Name         string         `json:"name"`
	ProviderType string         `json:"provider_type"`
	Config       map[string]any `json:"config,omitempty"`
	APIKey       string         `json:"-"`
	MaskedAPIKey string         `json:"api_key_masked,omitempty"`
	Enabled      bool           `json:"enabled"`
	Version      int64          `json:"version,omitempty"`
}

func (s *Store) CreateLLMProvider(ctx context.Context, provider LLMProvider) (int64, error) {
	if strings.TrimSpace(provider.Name) == "" || strings.TrimSpace(provider.ProviderType) == "" {
		return 0, errors.New("LLM provider name and type are required")
	}
	config, err := marshalLLMConfig(provider)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin LLM provider create: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO llm_providers(name, provider_type, config_json, secret_ciphertext) VALUES (?, ?, ?, ?)`, provider.Name, provider.ProviderType, config, []byte{})
	if err != nil {
		return 0, fmt.Errorf("insert LLM provider: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read LLM provider ID: %w", err)
	}
	ciphertext, err := s.vault.Encrypt([]byte(provider.APIKey), llmKeyAAD(id))
	if err != nil {
		return 0, fmt.Errorf("encrypt LLM provider key: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE llm_providers SET secret_ciphertext = ? WHERE id = ?`, ciphertext, id); err != nil {
		return 0, fmt.Errorf("store encrypted LLM provider key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit LLM provider: %w", err)
	}
	return id, nil
}

func (s *Store) UpdateLLMProvider(ctx context.Context, provider LLMProvider) error {
	if provider.ID <= 0 || strings.TrimSpace(provider.Name) == "" || strings.TrimSpace(provider.ProviderType) == "" {
		return errors.New("LLM provider ID, name and type are required")
	}
	config, err := marshalLLMConfig(provider)
	if err != nil {
		return err
	}
	ciphertext, err := s.vault.Encrypt([]byte(provider.APIKey), llmKeyAAD(provider.ID))
	if err != nil {
		return fmt.Errorf("encrypt LLM provider key: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `UPDATE llm_providers SET name = ?, provider_type = ?, config_json = ?, secret_ciphertext = ?, version = version + 1 WHERE id = ?`, provider.Name, provider.ProviderType, config, ciphertext, provider.ID)
	if err != nil {
		return fmt.Errorf("update LLM provider: %w", err)
	}
	return requireOneRow(result, "LLM provider not found")
}

func (s *Store) DeleteLLMProvider(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM llm_providers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete LLM provider: %w", err)
	}
	return requireOneRow(result, "LLM provider not found")
}

// GetLLMProvider 默认返回掩码；只有可信内部调用方才能显式解密。
func (s *Store) GetLLMProvider(ctx context.Context, id int64, revealSecret ...bool) (LLMProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, provider_type, config_json, secret_ciphertext, version FROM llm_providers WHERE id = ?`, id)
	if err != nil {
		return LLMProvider{}, fmt.Errorf("query LLM provider: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return LLMProvider{}, fmt.Errorf("read LLM provider: %w", err)
		}
		return LLMProvider{}, sql.ErrNoRows
	}
	p, ciphertext, err := scanLLMProvider(rows)
	if err != nil {
		return LLMProvider{}, err
	}
	if err := rows.Err(); err != nil {
		return LLMProvider{}, fmt.Errorf("read LLM provider: %w", err)
	}
	if len(revealSecret) > 0 && revealSecret[0] {
		if err := s.decryptLLMKey(&p, ciphertext); err != nil {
			return LLMProvider{}, err
		}
	} else {
		plain, err := s.vault.Decrypt(ciphertext, llmKeyAAD(p.ID))
		if err != nil {
			return LLMProvider{}, fmt.Errorf("decrypt LLM provider key: %w", err)
		}
		p.MaskedAPIKey = maskSecret(string(plain))
	}
	return p, nil
}

func (s *Store) ListLLMProviders(ctx context.Context, revealSecrets ...bool) ([]LLMProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, provider_type, config_json, secret_ciphertext, version FROM llm_providers`)
	if err != nil {
		return nil, fmt.Errorf("query LLM providers: %w", err)
	}
	defer rows.Close()
	providers := make([]LLMProvider, 0)
	for rows.Next() {
		p, ciphertext, err := scanLLMProvider(rows)
		if err != nil {
			return nil, err
		}
		if len(revealSecrets) > 0 && revealSecrets[0] {
			if err := s.decryptLLMKey(&p, ciphertext); err != nil {
				return nil, err
			}
		} else {
			plain, err := s.vault.Decrypt(ciphertext, llmKeyAAD(p.ID))
			if err != nil {
				return nil, fmt.Errorf("decrypt LLM provider key: %w", err)
			}
			p.MaskedAPIKey = maskSecret(string(plain))
		}
		providers = append(providers, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read LLM providers: %w", err)
	}
	sort.Slice(providers, func(i, j int) bool {
		return providers[i].ID < providers[j].ID
	})
	return providers, nil
}

func (s *Store) ListEnabledLLMProviders(ctx context.Context) ([]LLMProvider, error) {
	all, err := s.ListLLMProviders(ctx, true)
	if err != nil {
		return nil, err
	}
	enabled := make([]LLMProvider, 0, 1)
	for _, provider := range all {
		if provider.Enabled {
			return append(enabled, provider), nil
		}
	}
	return enabled, nil
}

func (s *Store) decryptLLMKey(provider *LLMProvider, ciphertext []byte) error {
	plain, err := s.vault.Decrypt(ciphertext, llmKeyAAD(provider.ID))
	if err != nil {
		return fmt.Errorf("decrypt LLM provider key: %w", err)
	}
	provider.APIKey = string(plain)
	return nil
}

func scanLLMProvider(rows *sql.Rows) (LLMProvider, []byte, error) {
	var p LLMProvider
	var config string
	var ciphertext []byte
	if err := rows.Scan(&p.ID, &p.Name, &p.ProviderType, &config, &ciphertext, &p.Version); err != nil {
		return LLMProvider{}, nil, fmt.Errorf("scan LLM provider: %w", err)
	}
	if err := json.Unmarshal([]byte(config), &p.Config); err != nil {
		return LLMProvider{}, nil, fmt.Errorf("decode LLM provider config: %w", err)
	}
	if p.Config == nil {
		p.Config = map[string]any{}
	}
	if enabled, ok := p.Config["_ach_enabled"].(bool); ok {
		p.Enabled = enabled
	} else {
		p.Enabled = true
	}
	delete(p.Config, "_ach_priority")
	delete(p.Config, "_ach_enabled")
	return p, ciphertext, nil
}

func marshalLLMConfig(provider LLMProvider) (string, error) {
	config := make(map[string]any, len(provider.Config)+2)
	for key, value := range provider.Config {
		if key != "base_url" && key != "model" {
			return "", errors.New("LLM config only supports base_url and model; API keys must use the encrypted field")
		}
		if _, ok := value.(string); !ok {
			return "", errors.New("LLM config values must be strings")
		}
		if key == "base_url" {
			raw, ok := value.(string)
			if !ok {
				return "", errors.New("LLM base_url must be a string")
			}
			endpoint, err := url.Parse(raw)
			if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
				return "", errors.New("LLM base_url must not contain embedded credentials, query or fragment")
			}
		}
		if key == "_ach_priority" || key == "_ach_enabled" || strings.EqualFold(key, "api_key") || strings.EqualFold(key, "password") || strings.EqualFold(key, "cookie") {
			return "", fmt.Errorf("LLM config contains reserved or secret field %q", key)
		}
		config[key] = value
	}
	config["_ach_enabled"] = provider.Enabled
	encoded, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("encode LLM provider config: %w", err)
	}
	return string(encoded), nil
}

func llmKeyAAD(id int64) []byte { return []byte(fmt.Sprintf("llm-provider:%d:api-key", id)) }

type Proxy struct {
	ID           int64  `json:"id,omitempty"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	Username     string `json:"-"`
	Password     string `json:"-"`
	Enabled      bool   `json:"enabled"`
	Healthy      bool   `json:"healthy"`
	FailureCount int    `json:"failure_count"`
	Version      int64  `json:"version,omitempty"`
	// BoundAccounts is display-only and is populated by the console API.
	BoundAccounts []string `json:"bound_accounts,omitempty"`
}

func (s *Store) CreateProxy(ctx context.Context, proxy Proxy) (int64, error) {
	if strings.TrimSpace(proxy.Name) == "" {
		return 0, errors.New("proxy name is required")
	}
	proxy, err := normalizeProxy(proxy)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin proxy create: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO proxies(name, proxy_url, auth_ciphertext) VALUES (?, ?, ?)`, proxy.Name, proxy.URL, []byte{})
	if err != nil {
		return 0, fmt.Errorf("insert proxy: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read proxy ID: %w", err)
	}
	ciphertext, err := s.encryptProxy(proxy, id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE proxies SET auth_ciphertext = ? WHERE id = ?`, ciphertext, id); err != nil {
		return 0, fmt.Errorf("store encrypted proxy config: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit proxy: %w", err)
	}
	return id, nil
}

func (s *Store) UpdateProxy(ctx context.Context, proxy Proxy) error {
	if proxy.ID <= 0 || strings.TrimSpace(proxy.Name) == "" {
		return errors.New("proxy ID and name are required")
	}
	proxy, err := normalizeProxy(proxy)
	if err != nil {
		return err
	}
	ciphertext, err := s.encryptProxy(proxy, proxy.ID)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE proxies SET name = ?, proxy_url = ?, auth_ciphertext = ?, version = version + 1 WHERE id = ?`, proxy.Name, proxy.URL, ciphertext, proxy.ID)
	if err != nil {
		return fmt.Errorf("update proxy: %w", err)
	}
	return requireOneRow(result, "proxy not found")
}

func (s *Store) DeleteProxy(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM proxies WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete proxy: %w", err)
	}
	return requireOneRow(result, "proxy not found")
}

func (s *Store) GetProxy(ctx context.Context, id int64) (Proxy, error) {
	var proxy Proxy
	var ciphertext []byte
	if err := s.db.QueryRowContext(ctx, `SELECT id, name, proxy_url, auth_ciphertext, version FROM proxies WHERE id = ?`, id).Scan(&proxy.ID, &proxy.Name, &proxy.URL, &ciphertext, &proxy.Version); err != nil {
		return Proxy{}, err
	}
	if err := s.decryptProxy(&proxy, ciphertext); err != nil {
		return Proxy{}, err
	}
	return proxy, nil
}

func (s *Store) ListProxies(ctx context.Context) ([]Proxy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, proxy_url, auth_ciphertext, version FROM proxies`)
	if err != nil {
		return nil, fmt.Errorf("query proxies: %w", err)
	}
	defer rows.Close()
	proxies := make([]Proxy, 0)
	for rows.Next() {
		var proxy Proxy
		var ciphertext []byte
		if err := rows.Scan(&proxy.ID, &proxy.Name, &proxy.URL, &ciphertext, &proxy.Version); err != nil {
			return nil, fmt.Errorf("scan proxy: %w", err)
		}
		if err := s.decryptProxy(&proxy, ciphertext); err != nil {
			return nil, err
		}
		proxies = append(proxies, proxy)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read proxies: %w", err)
	}
	sort.Slice(proxies, func(i, j int) bool {
		return proxies[i].ID < proxies[j].ID
	})
	return proxies, nil
}

// AccountProxy returns the proxy explicitly bound to an account. A bound
// proxy is authoritative: callers must fail instead of silently going direct
// when it is disabled or missing.
func (s *Store) AccountProxy(ctx context.Context, accountID int64) (Proxy, bool, error) {
	if accountID <= 0 {
		return Proxy{}, false, nil
	}
	var proxyID sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT proxy_id FROM accounts WHERE id=?`, accountID).Scan(&proxyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// 调用方已校验账号存在；审计/清理路径可能传入已删除的账号。
			return Proxy{}, false, nil
		}
		return Proxy{}, false, fmt.Errorf("read account proxy binding: %w", err)
	}
	if !proxyID.Valid || proxyID.Int64 <= 0 {
		return Proxy{}, false, nil
	}
	proxy, err := s.GetProxy(ctx, proxyID.Int64)
	if err != nil {
		return Proxy{}, false, fmt.Errorf("read bound proxy: %w", err)
	}
	if !proxy.Enabled {
		return Proxy{}, false, fmt.Errorf("bound proxy %q is disabled", proxy.Name)
	}
	return proxy, true, nil
}

// SelectProxy returns the healthy proxy explicitly bound to accountID via
// accounts.proxy_id. Unbound proxies never apply globally; accounts with no
// explicit proxy binding return sql.ErrNoRows so callers connect directly.
func (s *Store) SelectProxy(ctx context.Context, accountID int64) (Proxy, error) {
	if accountID <= 0 {
		return Proxy{}, sql.ErrNoRows
	}
	proxy, bound, err := s.AccountProxy(ctx, accountID)
	if err != nil {
		return Proxy{}, err
	}
	if !bound {
		return Proxy{}, sql.ErrNoRows
	}
	if !proxy.Healthy {
		return Proxy{}, errors.New("bound proxy is unhealthy")
	}
	return proxy, nil
}

// MigrateLegacyProxyBindings idempotently migrates legacy per-account proxy
// bindings stored inside proxies.auth_ciphertext.account_id into accounts.proxy_id
// (only when accounts.proxy_id is unset/NULL/0), and strips the legacy field from
// the encrypted payload so subsequent startups are a no-op.
func (s *Store) MigrateLegacyProxyBindings(ctx context.Context) error {
	var hasAuthColumn bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('proxies') WHERE name='auth_ciphertext')`).Scan(&hasAuthColumn); err != nil {
		return fmt.Errorf("check proxies table columns: %w", err)
	}
	if !hasAuthColumn {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, auth_ciphertext FROM proxies ORDER BY id`)
	if err != nil {
		return fmt.Errorf("query proxies for legacy binding migration: %w", err)
	}
	type legacyRow struct {
		id         int64
		ciphertext []byte
	}
	var all []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.id, &r.ciphertext); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan proxy for legacy binding migration: %w", err)
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read proxies for legacy binding migration: %w", err)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	type legacyProxyAuth struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		AccountID    int64  `json:"account_id"`
		Enabled      bool   `json:"enabled"`
		Healthy      bool   `json:"healthy"`
		FailureCount int    `json:"failure_count"`
	}
	for _, r := range all {
		plain, err := s.vault.Decrypt(r.ciphertext, proxyAAD(r.id))
		if err != nil {
			return fmt.Errorf("decrypt proxy %d during legacy binding migration: %w", r.id, err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(plain, &raw); err != nil {
			return fmt.Errorf("decode proxy %d payload during legacy binding migration: %w", r.id, err)
		}
		_, hasLegacyAccount := raw["account_id"]
		if !hasLegacyAccount {
			continue
		}
		var auth legacyProxyAuth
		if err := json.Unmarshal(plain, &auth); err != nil {
			return fmt.Errorf("decode proxy %d fields during legacy binding migration: %w", r.id, err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin legacy proxy binding migration for proxy %d: %w", r.id, err)
		}
		if auth.AccountID > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE accounts SET proxy_id = ? WHERE id = ? AND (proxy_id IS NULL OR proxy_id = 0)`, r.id, auth.AccountID); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migrate legacy proxy %d to account %d: %w", r.id, auth.AccountID, err)
			}
		}
		cleaned, err := s.encryptProxy(Proxy{
			ID:           r.id,
			Username:     auth.Username,
			Password:     auth.Password,
			Enabled:      auth.Enabled,
			Healthy:      auth.Healthy,
			FailureCount: auth.FailureCount,
		}, r.id)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE proxies SET auth_ciphertext = ?, version = version + 1 WHERE id = ?`, cleaned, r.id); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("rewrite cleaned proxy %d auth payload: %w", r.id, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit legacy proxy binding migration for proxy %d: %w", r.id, err)
		}
	}
	return nil
}

func (s *Store) ReportProxyResult(ctx context.Context, id int64, success bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin proxy health update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var proxy Proxy
	var ciphertext []byte
	if err := tx.QueryRowContext(ctx, `SELECT id, name, proxy_url, auth_ciphertext, version FROM proxies WHERE id = ?`, id).Scan(&proxy.ID, &proxy.Name, &proxy.URL, &ciphertext, &proxy.Version); err != nil {
		return err
	}
	if err := s.decryptProxy(&proxy, ciphertext); err != nil {
		return err
	}
	if success {
		proxy.FailureCount = 0
		proxy.Healthy = true
	} else {
		proxy.FailureCount++
		if proxy.FailureCount >= proxyFailureThreshold {
			proxy.Healthy = false
		}
	}
	newCiphertext, err := s.encryptProxy(proxy, id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE proxies SET auth_ciphertext = ?, version = version + 1 WHERE id = ?`, newCiphertext, id); err != nil {
		return fmt.Errorf("update proxy health: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit proxy health update: %w", err)
	}
	return nil
}

func (s *Store) encryptProxy(proxy Proxy, id int64) ([]byte, error) {
	plain, err := json.Marshal(proxyAuth{Username: proxy.Username, Password: proxy.Password, Enabled: proxy.Enabled, Healthy: proxy.Healthy, FailureCount: proxy.FailureCount})
	if err != nil {
		return nil, fmt.Errorf("encode proxy credentials: %w", err)
	}
	ciphertext, err := s.vault.Encrypt(plain, proxyAAD(id))
	if err != nil {
		return nil, fmt.Errorf("encrypt proxy credentials: %w", err)
	}
	return ciphertext, nil
}

type proxyAuth struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	Enabled      bool   `json:"enabled"`
	Healthy      bool   `json:"healthy"`
	FailureCount int    `json:"failure_count"`
}

func (s *Store) decryptProxy(proxy *Proxy, ciphertext []byte) error {
	plain, err := s.vault.Decrypt(ciphertext, proxyAAD(proxy.ID))
	if err != nil {
		return fmt.Errorf("decrypt proxy credentials: %w", err)
	}
	var auth proxyAuth
	if err := json.Unmarshal(plain, &auth); err != nil {
		return fmt.Errorf("decode proxy credentials: %w", err)
	}
	proxy.Username, proxy.Password = auth.Username, auth.Password
	proxy.Enabled, proxy.Healthy, proxy.FailureCount = auth.Enabled, auth.Healthy, auth.FailureCount
	return nil
}

func normalizeProxy(proxy Proxy) (Proxy, error) {
	parsed, err := url.Parse(strings.TrimSpace(proxy.URL))
	if err != nil {
		return Proxy{}, errors.New("proxy URL must be an HTTP(S) or SOCKS5 address without path, query or fragment")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h") || parsed.Hostname() == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return Proxy{}, errors.New("proxy URL must be an HTTP(S) or SOCKS5 address without path, query or fragment")
	}
	parsed.Scheme = scheme
	parsed.Path = ""
	parsed.RawPath = ""
	if parsed.User != nil {
		if proxy.Username == "" {
			proxy.Username = parsed.User.Username()
		}
		if proxy.Password == "" {
			proxy.Password, _ = parsed.User.Password()
		}
		parsed.User = nil
	}
	proxy.URL = parsed.String()
	if proxy.FailureCount < 0 {
		return Proxy{}, errors.New("proxy failure count must not be negative")
	}
	if proxy.Enabled && !proxy.Healthy && proxy.FailureCount == 0 {
		proxy.Healthy = true
	}
	return proxy, nil
}

func proxyAAD(id int64) []byte { return []byte(fmt.Sprintf("proxy:%d:auth", id)) }

type ChallengeTrace struct {
	ID            int64          `json:"id,omitempty"`
	AccountID     int64          `json:"account_id,omitempty"`
	ChallengeType string         `json:"challenge_type"`
	Status        string         `json:"status"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	Evidence      []byte         `json:"-"`
	HasEvidence   bool           `json:"has_evidence,omitempty"`
	CreatedAt     time.Time      `json:"created_at,omitempty"`
}

func (s *Store) SaveChallengeTrace(ctx context.Context, trace ChallengeTrace) (int64, error) {
	if strings.TrimSpace(trace.ChallengeType) == "" || strings.TrimSpace(trace.Status) == "" {
		return 0, errors.New("challenge type and status are required")
	}
	if len(trace.Evidence) > 2<<20 {
		return 0, errors.New("challenge evidence exceeds 2 MiB")
	}
	metadata, err := json.Marshal(trace.Metadata)
	if err != nil {
		return 0, fmt.Errorf("encode challenge trace metadata: %w", err)
	}
	if len(metadata) > 16<<10 {
		return 0, errors.New("challenge metadata exceeds 16 KiB")
	}
	createdAt := trace.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var accountID any
	if trace.AccountID > 0 {
		accountID = trace.AccountID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin challenge trace write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO challenge_traces(account_id, challenge_type, status, metadata_json, evidence_ciphertext, created_at) VALUES (?, ?, ?, ?, NULL, ?)`, accountID, trace.ChallengeType, trace.Status, string(metadata), createdAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, fmt.Errorf("insert challenge trace: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read challenge trace ID: %w", err)
	}
	if len(trace.Evidence) > 0 {
		ciphertext, err := s.vault.Encrypt(trace.Evidence, traceAAD(id))
		if err != nil {
			return 0, fmt.Errorf("encrypt challenge trace evidence: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE challenge_traces SET evidence_ciphertext = ? WHERE id = ?`, ciphertext, id); err != nil {
			return 0, fmt.Errorf("store challenge trace evidence: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit challenge trace: %w", err)
	}
	return id, nil
}

func (s *Store) ListChallengeTraces(ctx context.Context, accountID int64, since time.Time, limit int) ([]ChallengeTrace, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := `SELECT id, COALESCE(account_id, 0), challenge_type, status, metadata_json, COALESCE(length(evidence_ciphertext), 0), created_at FROM challenge_traces`
	args := make([]any, 0, 3)
	where := make([]string, 0, 2)
	if accountID > 0 {
		where = append(where, "account_id = ?")
		args = append(args, accountID)
	}
	if !since.IsZero() {
		where = append(where, "julianday(created_at) >= julianday(?)")
		args = append(args, since.UTC().Format(time.RFC3339Nano))
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += ` ORDER BY julianday(created_at) DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query challenge traces: %w", err)
	}
	defer rows.Close()
	traces := make([]ChallengeTrace, 0)
	for rows.Next() {
		var trace ChallengeTrace
		var metadata, created string
		var hasEvidence int
		if err := rows.Scan(&trace.ID, &trace.AccountID, &trace.ChallengeType, &trace.Status, &metadata, &hasEvidence, &created); err != nil {
			return nil, fmt.Errorf("scan challenge trace: %w", err)
		}
		if err := json.Unmarshal([]byte(metadata), &trace.Metadata); err != nil {
			return nil, fmt.Errorf("decode challenge trace metadata: %w", err)
		}
		trace.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			trace.CreatedAt, err = time.Parse("2006-01-02 15:04:05", created)
		}
		if err != nil {
			return nil, fmt.Errorf("parse challenge trace time: %w", err)
		}
		if hasEvidence > 0 {
			trace.HasEvidence = true
		}
		traces = append(traces, trace)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read challenge traces: %w", err)
	}
	return traces, nil
}

func (s *Store) GetChallengeTraceEvidence(ctx context.Context, id int64) ([]byte, error) {
	var ciphertext []byte
	if err := s.db.QueryRowContext(ctx, `SELECT evidence_ciphertext FROM challenge_traces WHERE id = ?`, id).Scan(&ciphertext); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, nil
	}
	evidence, err := s.vault.Decrypt(ciphertext, traceAAD(id))
	if err != nil {
		return nil, fmt.Errorf("decrypt challenge trace evidence: %w", err)
	}
	return evidence, nil
}

func (s *Store) CleanupChallengeTraces(ctx context.Context, now time.Time) (int64, error) {
	return s.CleanupChallengeTracesWithLimits(ctx, now, 7, 300)
}

// CleanupChallengeTracesWithLimits removes traces older than retentionDays and then
// keeps only the newest maxRows records. Non-positive limits use safe defaults.
func (s *Store) CleanupChallengeTracesWithLimits(ctx context.Context, now time.Time, retentionDays, maxRows int) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if retentionDays <= 0 {
		retentionDays = 7
	}
	if maxRows <= 0 {
		maxRows = 300
	}
	deleted, err := s.PruneChallengeTracesBefore(ctx, now.UTC().Add(-time.Duration(retentionDays)*24*time.Hour))
	if err != nil {
		return 0, err
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM challenge_traces WHERE id NOT IN (SELECT id FROM challenge_traces ORDER BY julianday(created_at) DESC, id DESC LIMIT ?)`, maxRows)
	if err != nil {
		return deleted, fmt.Errorf("cap challenge traces: %w", err)
	}
	capped, err := result.RowsAffected()
	if err != nil {
		return deleted, fmt.Errorf("count capped challenge traces: %w", err)
	}
	return deleted + capped, nil
}

func (s *Store) PruneChallengeTracesBefore(ctx context.Context, before time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM challenge_traces WHERE julianday(created_at) < julianday(?)`, before.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, fmt.Errorf("prune challenge traces: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned challenge traces: %w", err)
	}
	return count, nil
}

func traceAAD(id int64) []byte { return []byte(fmt.Sprintf("challenge-trace:%d:evidence", id)) }

func requireOneRow(result sql.Result, missing string) error {
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check affected row: %w", err)
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func maskSecret(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) <= 4 {
		return strings.Repeat("*", len(secret))
	}
	return "***" + secret[len(secret)-4:]
}

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

type NotifyChannel struct {
	ID            int64             `json:"id,omitempty"`
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	Config        map[string]any    `json:"config,omitempty"`
	Secrets       map[string]string `json:"-"`
	MaskedSecrets map[string]string `json:"secrets_masked,omitempty"`
	Enabled       bool              `json:"enabled"`
	Version       int64             `json:"version,omitempty"`
}

func (s *Store) CreateNotifyChannel(ctx context.Context, channel NotifyChannel) (int64, error) {
	if err := validateNotifyChannel(channel); err != nil {
		return 0, err
	}
	config, err := marshalNotifyConfig(channel)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin notification channel create: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO notify_channels(name, channel_type, config_json, secret_ciphertext) VALUES(?, ?, ?, ?)`, strings.TrimSpace(channel.Name), channel.Type, config, []byte{})
	if err != nil {
		return 0, fmt.Errorf("insert notification channel: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	ciphertext, err := s.encryptNotifySecrets(channel.Secrets, id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_channels SET secret_ciphertext = ? WHERE id = ?`, ciphertext, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit notification channel: %w", err)
	}
	return id, nil
}

func (s *Store) UpdateNotifyChannel(ctx context.Context, channel NotifyChannel) error {
	if channel.ID <= 0 {
		return errors.New("notification channel ID is required")
	}
	if err := validateNotifyChannel(channel); err != nil {
		return err
	}
	current, err := s.GetNotifyChannel(ctx, channel.ID, true)
	if err != nil {
		return err
	}
	secrets := make(map[string]string, len(current.Secrets)+len(channel.Secrets))
	for key, value := range current.Secrets {
		secrets[key] = value
	}
	for key, value := range channel.Secrets {
		if strings.TrimSpace(value) != "" {
			secrets[key] = value
		}
	}
	channel.Secrets = secrets
	config, err := marshalNotifyConfig(channel)
	if err != nil {
		return err
	}
	ciphertext, err := s.encryptNotifySecrets(channel.Secrets, channel.ID)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE notify_channels SET name = ?, channel_type = ?, config_json = ?, secret_ciphertext = ?, version = version + 1 WHERE id = ?`, strings.TrimSpace(channel.Name), channel.Type, config, ciphertext, channel.ID)
	if err != nil {
		return fmt.Errorf("update notification channel: %w", err)
	}
	return requireOneRow(result, "notification channel not found")
}

func (s *Store) DeleteNotifyChannel(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete notification channel: %w", err)
	}
	return requireOneRow(result, "notification channel not found")
}

func (s *Store) GetNotifyChannel(ctx context.Context, id int64, revealSecret ...bool) (NotifyChannel, error) {
	var channel NotifyChannel
	var config string
	var ciphertext []byte
	if err := s.db.QueryRowContext(ctx, `SELECT id, name, channel_type, config_json, secret_ciphertext, version FROM notify_channels WHERE id = ?`, id).Scan(&channel.ID, &channel.Name, &channel.Type, &config, &ciphertext, &channel.Version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NotifyChannel{}, sql.ErrNoRows
		}
		return NotifyChannel{}, err
	}
	if err := decodeNotifyConfig(&channel, config); err != nil {
		return NotifyChannel{}, err
	}
	secrets, err := s.decryptNotifySecrets(ciphertext, channel.ID)
	if err != nil {
		return NotifyChannel{}, err
	}
	if len(revealSecret) > 0 && revealSecret[0] {
		channel.Secrets = secrets
	} else {
		channel.MaskedSecrets = maskSecrets(secrets)
	}
	return channel, nil
}

func (s *Store) ListNotifyChannels(ctx context.Context, revealSecrets ...bool) ([]NotifyChannel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, channel_type, config_json, secret_ciphertext, version FROM notify_channels ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query notification channels: %w", err)
	}
	defer rows.Close()
	channels := make([]NotifyChannel, 0)
	for rows.Next() {
		var channel NotifyChannel
		var config string
		var ciphertext []byte
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Type, &config, &ciphertext, &channel.Version); err != nil {
			return nil, err
		}
		if err := decodeNotifyConfig(&channel, config); err != nil {
			return nil, err
		}
		secrets, err := s.decryptNotifySecrets(ciphertext, channel.ID)
		if err != nil {
			return nil, err
		}
		if len(revealSecrets) > 0 && revealSecrets[0] {
			channel.Secrets = secrets
		} else {
			channel.MaskedSecrets = maskSecrets(secrets)
		}
		channels = append(channels, channel)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return channels, nil
}

func validateNotifyChannel(channel NotifyChannel) error {
	if strings.TrimSpace(channel.Name) == "" || len(channel.Name) > 100 {
		return errors.New("notification channel name is required")
	}
	switch channel.Type {
	case "telegram", "feishu", "wecom", "webhook":
	default:
		return errors.New("unsupported notification channel type")
	}
	for key, value := range channel.Config {
		text, ok := value.(string)
		if !ok {
			return errors.New("notification config values must be strings")
		}
		switch key {
		case "chat_id", "hmac_header":
		case "api_base_url":
			endpoint, err := url.Parse(text)
			if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
				return errors.New("notification API base URL must not contain credentials or query")
			}
		default:
			return errors.New("unsupported notification config field; secrets must use the encrypted secrets object")
		}
	}
	return nil
}

func marshalNotifyConfig(channel NotifyChannel) (string, error) {
	config := make(map[string]any, len(channel.Config)+1)
	for key, value := range channel.Config {
		config[key] = value
	}
	config["_ach_enabled"] = channel.Enabled
	encoded, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("encode notification config: %w", err)
	}
	return string(encoded), nil
}

func decodeNotifyConfig(channel *NotifyChannel, raw string) error {
	if err := json.Unmarshal([]byte(raw), &channel.Config); err != nil {
		return fmt.Errorf("decode notification config: %w", err)
	}
	if channel.Config == nil {
		channel.Config = map[string]any{}
	}
	if enabled, ok := channel.Config["_ach_enabled"].(bool); ok {
		channel.Enabled = enabled
	} else {
		channel.Enabled = true
	}
	delete(channel.Config, "_ach_enabled")
	return nil
}

func (s *Store) encryptNotifySecrets(secrets map[string]string, id int64) ([]byte, error) {
	if secrets == nil {
		secrets = map[string]string{}
	}
	plain, err := json.Marshal(secrets)
	if err != nil {
		return nil, fmt.Errorf("encode notification secrets: %w", err)
	}
	ciphertext, err := s.vault.Encrypt(plain, notifyAAD(id))
	if err != nil {
		return nil, fmt.Errorf("encrypt notification secrets: %w", err)
	}
	return ciphertext, nil
}

func (s *Store) decryptNotifySecrets(ciphertext []byte, id int64) (map[string]string, error) {
	plain, err := s.vault.Decrypt(ciphertext, notifyAAD(id))
	if err != nil {
		return nil, fmt.Errorf("decrypt notification secrets: %w", err)
	}
	secrets := map[string]string{}
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &secrets); err != nil {
			return nil, fmt.Errorf("decode notification secrets: %w", err)
		}
	}
	return secrets, nil
}

func notifyAAD(id int64) []byte { return []byte(fmt.Sprintf("notify-channel:%d:secrets", id)) }

func maskSecrets(secrets map[string]string) map[string]string {
	masked := make(map[string]string, len(secrets))
	for key, value := range secrets {
		masked[key] = maskSecret(value)
	}
	return masked
}

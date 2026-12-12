package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrCredentialNotFound = errors.New("credential not found")

type Account struct {
	ID        int64
	Name      string
	SiteType  string
	BaseURL   string
	Enabled   bool
	CreatedAt time.Time
}

type Credential struct {
	AccountID int64
	Name      string
	Value     []byte
	Version   uint64
	UpdatedAt time.Time
}

func (s *Store) CreateAccount(ctx context.Context, name, siteType, baseURL string) (int64, error) {
	result, err := s.db.ExecContext(ctx, `INSERT INTO accounts(name, site_type, base_url) VALUES (?, ?, ?)`, name, siteType, baseURL)
	if err != nil {
		return 0, fmt.Errorf("create account: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read created account id: %w", err)
	}
	return id, nil
}

// PutCredential encrypts a credential and atomically updates it only at expectedVersion.
// Use expectedVersion=0 to create a credential that does not already exist.
func (s *Store) PutCredential(ctx context.Context, accountID int64, name string, value []byte, expectedVersion uint64) (uint64, error) {
	associatedData := []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name))
	ciphertext, err := s.vault.Encrypt(value, associatedData)
	if err != nil {
		return 0, err
	}
	if expectedVersion == 0 {
		result, err := s.db.ExecContext(ctx, `INSERT INTO credentials(account_id, name, ciphertext, version)
			VALUES (?, ?, ?, 1) ON CONFLICT(account_id, name) DO NOTHING`, accountID, name, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("create credential: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("inspect credential insert: %w", err)
		}
		if rows == 0 {
			return 0, ErrVersionConflict
		}
		return 1, nil
	}
	result, err := s.db.ExecContext(ctx, `UPDATE credentials SET ciphertext = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP
		WHERE account_id = ? AND name = ? AND version = ?`, ciphertext, accountID, name, expectedVersion)
	if err != nil {
		return 0, fmt.Errorf("update credential: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("inspect credential update: %w", err)
	}
	if rows == 0 {
		return 0, ErrVersionConflict
	}
	return expectedVersion + 1, nil
}

func (s *Store) GetCredential(ctx context.Context, accountID int64, name string) (Credential, error) {
	var record Credential
	var ciphertext []byte
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT account_id, name, ciphertext, version, updated_at
		FROM credentials WHERE account_id = ? AND name = ?`, accountID, name).
		Scan(&record.AccountID, &record.Name, &ciphertext, &record.Version, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Credential{}, ErrCredentialNotFound
	}
	if err != nil {
		return Credential{}, fmt.Errorf("read credential: %w", err)
	}
	associatedData := []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name))
	record.Value, err = s.vault.Decrypt(ciphertext, associatedData)
	if err != nil {
		return Credential{}, err
	}
	record.UpdatedAt, err = time.Parse("2006-01-02 15:04:05", updatedAt)
	if err != nil {
		return Credential{}, fmt.Errorf("parse credential timestamp: %w", err)
	}
	return record, nil
}

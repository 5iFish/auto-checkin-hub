package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *Store) ListCredentials(ctx context.Context, accountID int64) (map[string]Credential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,ciphertext,version,updated_at FROM credentials WHERE account_id=? ORDER BY name`, accountID)
	if err != nil {
		return nil, fmt.Errorf("list encrypted credentials: %w", err)
	}
	defer rows.Close()
	out := make(map[string]Credential)
	for rows.Next() {
		var name string
		var ciphertext []byte
		var version uint64
		var raw string
		if err := rows.Scan(&name, &ciphertext, &version, &raw); err != nil {
			return nil, err
		}
		plain, err := s.vault.Decrypt(ciphertext, []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name)))
		if err != nil {
			return nil, err
		}
		updated, err := parseDBTime(raw)
		if err != nil {
			return nil, err
		}
		out[name] = Credential{AccountID: accountID, Name: name, Value: plain, Version: version, UpdatedAt: updated}
	}
	return out, rows.Err()
}

func (s *Store) PutCredentialsCAS(ctx context.Context, accountID int64, values map[string][]byte, expected map[string]uint64) error {
	for name := range values {
		if !IsSecretKey(name) {
			return fmt.Errorf("%w: %s", ErrInvalidSecretKey, name)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for name, value := range values {
		version, ok := expected[name]
		if !ok {
			return fmt.Errorf("missing expected credential version for %s", name)
		}
		if len(value) == 0 {
			if version == 0 {
				continue
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE account_id=? AND name=? AND version=?`, accountID, name, version)
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if affected == 0 {
				return ErrVersionConflict
			}
			continue
		}
		ciphertext, err := s.vault.Encrypt(value, []byte(fmt.Sprintf("account:%d:credential:%s", accountID, name)))
		if err != nil {
			return err
		}
		if version == 0 {
			result, err := tx.ExecContext(ctx, `INSERT INTO credentials(account_id,name,ciphertext,version) VALUES(?,?,?,1) ON CONFLICT(account_id,name) DO NOTHING`, accountID, name, ciphertext)
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil || affected == 0 {
				return ErrVersionConflict
			}
			continue
		}
		result, err := tx.ExecContext(ctx, `UPDATE credentials SET ciphertext=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE account_id=? AND name=? AND version=?`, ciphertext, accountID, name, version)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrVersionConflict
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteCredential(ctx context.Context, accountID int64, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE account_id=? AND name=?`, accountID, name)
	return err
}

func (s *Store) ListConfiguredSecrets(ctx context.Context, accountID int64) (map[string]bool, error) {
	records, err := s.ListCredentials(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(records))
	for name, record := range records {
		if IsSecretKey(name) && len(record.Value) > 0 {
			out[name] = true
		}
	}
	return out, nil
}

func (s *Store) CredentialVersion(ctx context.Context, accountID int64, name string) (uint64, error) {
	var v uint64
	err := s.db.QueryRowContext(ctx, `SELECT version FROM credentials WHERE account_id=? AND name=?`, accountID, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func (s *Store) SetCheckInTime(ctx context.Context, accountID int64, at time.Time) error {
	return s.SetAccountPlannedAt(ctx, accountID, at)
}

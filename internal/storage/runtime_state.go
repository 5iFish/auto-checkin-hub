package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

func runtimeStateAAD(accountID int64) []byte {
	return []byte(fmt.Sprintf("account:%d:runtime_state", accountID))
}

// GetAccountRuntimeState reads and decrypts the runtime session/cache state for
// an account. When no row exists yet, it returns an empty state with version 0.
func (s *Store) GetAccountRuntimeState(ctx context.Context, accountID int64) (AccountRuntimeState, uint64, error) {
	var ciphertext []byte
	var version uint64
	err := s.db.QueryRowContext(ctx, `SELECT ciphertext, version FROM account_runtime_states WHERE account_id = ?`, accountID).
		Scan(&ciphertext, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountRuntimeState{}, 0, nil
	}
	if err != nil {
		return AccountRuntimeState{}, 0, fmt.Errorf("read account runtime state: %w", err)
	}
	plain, err := s.vault.Decrypt(ciphertext, runtimeStateAAD(accountID))
	if err != nil {
		return AccountRuntimeState{}, 0, fmt.Errorf("decrypt account runtime state: %w", err)
	}
	var state AccountRuntimeState
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &state); err != nil {
			return AccountRuntimeState{}, 0, fmt.Errorf("decode account runtime state: %w", err)
		}
	}
	return state, version, nil
}

// PutAccountRuntimeStateCAS encrypts and atomically writes the runtime state
// only when the stored version matches expectedVersion (use 0 for initial insert).
func (s *Store) PutAccountRuntimeStateCAS(ctx context.Context, accountID int64, state AccountRuntimeState, expectedVersion uint64) (uint64, error) {
	plain, err := json.Marshal(state)
	if err != nil {
		return 0, fmt.Errorf("encode account runtime state: %w", err)
	}
	ciphertext, err := s.vault.Encrypt(plain, runtimeStateAAD(accountID))
	if err != nil {
		return 0, fmt.Errorf("encrypt account runtime state: %w", err)
	}
	if expectedVersion == 0 {
		result, err := s.db.ExecContext(ctx, `INSERT INTO account_runtime_states(account_id, ciphertext, version)
			VALUES (?, ?, 1) ON CONFLICT(account_id) DO NOTHING`, accountID, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("create account runtime state: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("inspect account runtime state insert: %w", err)
		}
		if rows == 0 {
			return 0, ErrVersionConflict
		}
		return 1, nil
	}
	result, err := s.db.ExecContext(ctx, `UPDATE account_runtime_states
		SET ciphertext = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP
		WHERE account_id = ? AND version = ?`, ciphertext, accountID, expectedVersion)
	if err != nil {
		return 0, fmt.Errorf("update account runtime state: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("inspect account runtime state update: %w", err)
	}
	if rows == 0 {
		return 0, ErrVersionConflict
	}
	return expectedVersion + 1, nil
}

// UpdateAccountRuntimeState atomically reads, mutates, and persists the account
// runtime state inside a single SQLite transaction.
func (s *Store) UpdateAccountRuntimeState(ctx context.Context, accountID int64, mutate func(*AccountRuntimeState)) error {
	if mutate == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin runtime state update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.updateRuntimeTx(ctx, tx, accountID, func(state *AccountRuntimeState) error {
		mutate(state)
		return nil
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) updateRuntimeTx(ctx context.Context, tx *sql.Tx, accountID int64, mutate func(*AccountRuntimeState) error) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?)`, accountID).Scan(&exists); err != nil {
		return fmt.Errorf("check runtime state account: %w", err)
	}
	if !exists {
		return ErrAccountNotFound
	}

	var ciphertext []byte
	var version uint64
	var state AccountRuntimeState
	err := tx.QueryRowContext(ctx, `SELECT ciphertext, version FROM account_runtime_states WHERE account_id = ?`, accountID).
		Scan(&ciphertext, &version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read account runtime state: %w", err)
	}
	if err == nil {
		plain, decErr := s.vault.Decrypt(ciphertext, runtimeStateAAD(accountID))
		if decErr != nil {
			return fmt.Errorf("decrypt account runtime state: %w", decErr)
		}
		if len(plain) > 0 {
			if unmarshalErr := json.Unmarshal(plain, &state); unmarshalErr != nil {
				return fmt.Errorf("decode account runtime state: %w", unmarshalErr)
			}
		}
	}

	if err := mutate(&state); err != nil {
		return err
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode account runtime state: %w", err)
	}
	nextCiphertext, err := s.vault.Encrypt(encoded, runtimeStateAAD(accountID))
	if err != nil {
		return fmt.Errorf("encrypt account runtime state: %w", err)
	}
	if version == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_runtime_states(account_id, ciphertext, version) VALUES (?, ?, 1)`, accountID, nextCiphertext); err != nil {
			return fmt.Errorf("insert account runtime state: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE account_runtime_states SET ciphertext = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE account_id = ?`, nextCiphertext, accountID); err != nil {
			return fmt.Errorf("update account runtime state: %w", err)
		}
	}
	return nil
}

// ClearAccountBrowserRuntimeState clears the browser resident snapshot and saved
// browser cookie jar for an account without affecting auth_secrets, account_config,
// or non-browser runtime fields.
func (s *Store) ClearAccountBrowserRuntimeState(ctx context.Context, accountID int64) error {
	err := s.UpdateAccountRuntimeState(ctx, accountID, func(state *AccountRuntimeState) {
		state.ResidentState = nil
		state.BrowserCookies = nil
	})
	if errors.Is(err, ErrAccountNotFound) {
		return nil
	}
	return err
}

// DeleteAccountRuntimeState removes the encrypted runtime state row for an account.
func (s *Store) DeleteAccountRuntimeState(ctx context.Context, accountID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM account_runtime_states WHERE account_id = ?`, accountID)
	return err
}

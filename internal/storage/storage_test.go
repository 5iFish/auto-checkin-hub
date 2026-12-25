package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	vault, err := NewVault(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestVaultEncryptDecryptAndAuthenticate(t *testing.T) {
	vault, err := NewVault(bytes.Repeat([]byte{7}, masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("a sensitive session token")
	ciphertext, err := vault.Encrypt(plain, []byte("record:1"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	decrypted, err := vault.Decrypt(ciphertext, []byte("record:1"))
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("round trip failed: %q, %v", decrypted, err)
	}
	if _, err := vault.Decrypt(ciphertext, []byte("record:2")); err == nil {
		t.Fatal("expected associated data authentication failure")
	}
	ciphertext[len(ciphertext)-1] ^= 0x80
	if _, err := vault.Decrypt(ciphertext, []byte("record:1")); err == nil {
		t.Fatal("expected ciphertext tampering to fail authentication")
	}
}

func TestLoadOrCreateVaultPersistsRandomKey(t *testing.T) {
	t.Setenv("ACH_MASTER_KEY", "")
	dir := t.TempDir()
	first, err := LoadOrCreateVault(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateVault(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := first.Encrypt([]byte("persisted"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := second.Decrypt(ciphertext, nil); err != nil || string(plain) != "persisted" {
		t.Fatalf("master key was not persisted: %q, %v", plain, err)
	}
	info, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || info.Size() != masterKeySize {
		t.Fatalf("expected 32-byte key file, stat=%v err=%v", info, err)
	}
}

func TestMigrationsAreIdempotentAndEnableWALAndForeignKeys(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	if err := migrate(ctx, store.db); err != nil {
		t.Fatalf("second migration run failed: %v", err)
	}
	for _, table := range []string{"settings", "accounts", "credentials", "account_runtime_states", "checkin_logs", "usage_cache", "llm_providers", "proxies", "notify_channels", "challenge_traces"} {
		var found int
		if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&found); err != nil || found != 1 {
			t.Errorf("table %s missing (found=%d, err=%v)", table, found, err)
		}
	}
	var journalMode string
	if err := store.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil || journalMode != "wal" {
		t.Errorf("expected WAL journal mode, got %q (err=%v)", journalMode, err)
	}
	var foreignKeys int
	if err := store.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Errorf("expected foreign keys enabled, got %d (err=%v)", foreignKeys, err)
	}
}

func TestCredentialEncryptionAndVersionCAS(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	accountID, err := store.CreateAccount(ctx, "sample", "newapi", "https://example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("cookie=private")
	version, err := store.PutCredential(ctx, accountID, "cookie", secret, 0)
	if err != nil || version != 1 {
		t.Fatalf("create credential: version=%d err=%v", version, err)
	}
	var raw []byte
	if err := store.db.QueryRowContext(ctx, `SELECT ciphertext FROM credentials WHERE account_id=? AND name=?`, accountID, "cookie").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) {
		t.Fatal("database contains plaintext credential")
	}
	record, err := store.GetCredential(ctx, accountID, "cookie")
	if err != nil || record.Version != 1 || !bytes.Equal(record.Value, secret) {
		t.Fatalf("read credential: record=%+v err=%v", record, err)
	}
	if _, err := store.PutCredential(ctx, accountID, "cookie", []byte("stale write"), 0); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected create CAS conflict, got %v", err)
	}
	for _, forbidden := range []string{"pat", "token", "email", "new_api_refresh", "totp_code", "checkin_page_path", "challenge_auto_verify", "browser_cookies", "browser_action_baseline", "auth_mode"} {
		if _, err := store.PutCredential(ctx, accountID, forbidden, []byte("x"), 0); !errors.Is(err, ErrInvalidSecretKey) {
			t.Fatalf("expected PutCredential(%q) to reject non-canonical key, got %v", forbidden, err)
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for _, value := range []string{"first", "second"} {
		wg.Add(1)
		go func(value string) {
			defer wg.Done()
			_, err := store.PutCredential(ctx, accountID, "cookie", []byte(value), 1)
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(err, ErrVersionConflict) {
				t.Errorf("unexpected concurrent update error: %v", err)
			}
		}(value)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("exactly one concurrent writer should win; got %d", wins)
	}
	updated, err := store.GetCredential(ctx, accountID, "cookie")
	if err != nil || updated.Version != 2 {
		t.Fatalf("expected final version 2, got %+v err=%v", updated, err)
	}
}

func TestCredentialCiphertextTamperingFails(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	accountID, err := store.CreateAccount(ctx, "sample", "sub2api", "https://example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutCredential(ctx, accountID, "totp_secret", []byte("secret"), 0); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err := store.db.QueryRowContext(ctx, `SELECT ciphertext FROM credentials WHERE account_id=? AND name=?`, accountID, "totp_secret").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 0x80
	if _, err := store.db.ExecContext(ctx, `UPDATE credentials SET ciphertext=? WHERE account_id=? AND name=?`, ciphertext, accountID, "totp_secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCredential(ctx, accountID, "totp_secret"); err == nil {
		t.Fatal("expected tampered credential to fail decryption")
	}
}

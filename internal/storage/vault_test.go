package storage

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLoadOrCreateVaultUsesConfiguredKeyWithoutReadingEnv(t *testing.T) {
	key := bytes.Repeat([]byte{0x19}, masterKeySize)
	// Sub-package storage must NOT read ACH_MASTER_KEY directly from environment.
	t.Setenv("ACH_MASTER_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x28}, masterKeySize)))
	dir := t.TempDir()
	vault, err := LoadOrCreateVault(dir, hex.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := vault.Encrypt([]byte("configured-key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := other.Decrypt(ciphertext, nil); err != nil || string(plaintext) != "configured-key" {
		t.Fatalf("configured master key was not selected: plaintext=%q err=%v", plaintext, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); !os.IsNotExist(err) {
		t.Fatalf("configured key should not create a local key file, stat error=%v", err)
	}
}

func TestLoadOrCreateVaultRejectsInvalidConfiguredKey(t *testing.T) {
	if _, err := LoadOrCreateVault(t.TempDir(), "not-a-32-byte-key"); err == nil {
		t.Fatal("expected an invalid configured key to fail")
	}
}

func TestConcurrentVaultCreationUsesSingleCompleteKey(t *testing.T) {
	t.Setenv("ACH_MASTER_KEY", "")
	dir := t.TempDir()
	const workers = 16
	vaults := make([]*Vault, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			vaults[i], errs[i] = LoadOrCreateVault(dir, "")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent vault initialization %d failed: %v", i, err)
		}
	}
	ciphertext, err := vaults[0].Encrypt([]byte("shared-master-key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, vault := range vaults[1:] {
		plaintext, err := vault.Decrypt(ciphertext, nil)
		if err != nil || string(plaintext) != "shared-master-key" {
			t.Fatalf("vault %d did not load the shared key: plaintext=%q err=%v", i+1, plaintext, err)
		}
	}
}

package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const masterKeySize = 32

// Vault encrypts secret values with AES-256-GCM. AAD binds ciphertext to its record.
type Vault struct {
	aead cipher.AEAD
	key  []byte
}

func NewVault(key []byte) (*Vault, error) {
	if len(key) != masterKeySize {
		return nil, fmt.Errorf("master key must be exactly %d bytes", masterKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-GCM: %w", err)
	}
	return &Vault{aead: aead, key: append([]byte(nil), key...)}, nil
}

// DeriveKey returns a purpose-separated subkey for signing or other internal use.
func (v *Vault) DeriveKey(purpose string) []byte {
	if v == nil || len(v.key) != masterKeySize {
		return nil
	}
	mac := hmac.New(sha256.New, v.key)
	_, _ = mac.Write([]byte("auto-checkin-hub/" + purpose))
	return mac.Sum(nil)
}

func (v *Vault) Encrypt(plaintext, associatedData []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, errors.New("vault is not initialized")
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	return v.aead.Seal(nonce, nonce, plaintext, associatedData), nil
}

func (v *Vault) Decrypt(ciphertext, associatedData []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, errors.New("vault is not initialized")
	}
	nonceSize := v.aead.NonceSize()
	if len(ciphertext) < nonceSize+v.aead.Overhead() {
		return nil, errors.New("encrypted value is truncated")
	}
	plaintext, err := v.aead.Open(nil, ciphertext[:nonceSize], ciphertext[nonceSize:], associatedData)
	if err != nil {
		return nil, fmt.Errorf("decrypt encrypted value: %w", err)
	}
	return plaintext, nil
}

// LoadOrCreateVault prefers ACH_MASTER_KEY, then a supplied config key, then dataDir/master.key.
// Keys may be 32 raw bytes, 64 hexadecimal characters, or base64/base64url encoded bytes.
func LoadOrCreateVault(dataDir, configuredKey string) (*Vault, error) {
	if envKey, ok := os.LookupEnv("ACH_MASTER_KEY"); ok && envKey != "" {
		key, err := decodeMasterKey(envKey)
		if err != nil {
			return nil, fmt.Errorf("decode ACH_MASTER_KEY: %w", err)
		}
		return NewVault(key)
	}
	if configuredKey != "" {
		key, err := decodeMasterKey(configuredKey)
		if err != nil {
			return nil, fmt.Errorf("decode configured master_key: %w", err)
		}
		return NewVault(key)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	keyPath := filepath.Join(dataDir, "master.key")
	key, err := readMasterKeyFile(keyPath)
	if err == nil {
		return NewVault(key)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	key = make([]byte, masterKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		key, err = readMasterKeyFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read concurrently created master key: %w", err)
		}
		return NewVault(key)
	}
	if err != nil {
		return nil, fmt.Errorf("create master key: %w", err)
	}
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write master key: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("sync master key: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close master key: %w", err)
	}
	return NewVault(key)
}

func readMasterKeyFile(path string) ([]byte, error) {
	for attempt := 0; attempt < 100; attempt++ {
		key, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(key) == masterKeySize {
			return key, nil
		}
		if len(key) > masterKeySize {
			return nil, fmt.Errorf("master key file must contain exactly %d bytes", masterKeySize)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, fmt.Errorf("master key file did not reach %d bytes", masterKeySize)
}

func decodeMasterKey(encoded string) ([]byte, error) {
	value := strings.TrimSpace(encoded)
	if len(value) == masterKeySize*2 {
		if key, err := hex.DecodeString(value); err == nil && len(key) == masterKeySize {
			return key, nil
		}
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if key, err := encoding.DecodeString(value); err == nil && len(key) == masterKeySize {
			return key, nil
		}
	}
	if len(encoded) == masterKeySize {
		return []byte(encoded), nil
	}
	return nil, errors.New("key must decode to exactly 32 bytes (hex, base64, or raw)")
}

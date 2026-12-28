package browser

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	fingerprintSeedFile = ".cloakbrowser-seed"
	fingerprintSeedMin  = 10000
	fingerprintSeedMax  = 99999
)

// resolveFingerprintPlatform maps the configured fingerprint platform and host OS
// to the value passed to CloakBrowser's --fingerprint-platform switch.
// Returning "" disables --fingerprint* flag injection completely.
func resolveFingerprintPlatform(configured, goos string) string {
	switch strings.ToLower(strings.TrimSpace(configured)) {
	case "off":
		return ""
	case "windows":
		return "windows"
	case "macos":
		return "macos"
	case "linux":
		return "linux"
	case "":
		if goos == "darwin" {
			return "macos"
		}
		return "windows"
	default:
		return ""
	}
}

// ensureProfileFingerprintSeed returns the persistent per-account CloakBrowser
// fingerprint seed stored at <profileDir>/.cloakbrowser-seed.
// If missing or corrupted/out-of-range, a fresh cryptographically random seed in
// [10000, 99999] is generated and atomically written with 0600 permissions.
func ensureProfileFingerprintSeed(profileDir string) (int, error) {
	if strings.TrimSpace(profileDir) == "" {
		return 0, errors.New("profile directory is required for fingerprint seed")
	}
	seedPath := filepath.Join(profileDir, fingerprintSeedFile)
	if data, err := os.ReadFile(seedPath); err == nil {
		if seed, ok := parseFingerprintSeed(string(data)); ok {
			return seed, nil
		}
		log.Printf("browser fingerprint_seed_regenerated profile=%s reason=invalid_or_corrupt", filepath.Base(profileDir))
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("read fingerprint seed: %w", err)
	}

	if err := prepareProfileDirectory(profileDir); err != nil {
		return 0, err
	}
	seed, err := generateFingerprintSeed()
	if err != nil {
		return 0, fmt.Errorf("generate fingerprint seed: %w", err)
	}
	if err := writeFingerprintSeedAtomic(profileDir, seedPath, seed); err != nil {
		return 0, err
	}
	return seed, nil
}

func parseFingerprintSeed(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, false
		}
	}
	seed, err := strconv.Atoi(trimmed)
	if err != nil || seed < fingerprintSeedMin || seed > fingerprintSeedMax {
		return 0, false
	}
	return seed, true
}

func generateFingerprintSeed() (int, error) {
	span := big.NewInt(fingerprintSeedMax - fingerprintSeedMin + 1)
	n, err := rand.Int(rand.Reader, span)
	if err != nil {
		return 0, err
	}
	return int(n.Int64()) + fingerprintSeedMin, nil
}

func writeFingerprintSeedAtomic(profileDir, seedPath string, seed int) error {
	tmp, err := os.CreateTemp(profileDir, fingerprintSeedFile+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp fingerprint seed: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp fingerprint seed: %w", err)
	}
	if _, err := fmt.Fprintf(tmp, "%d\n", seed); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp fingerprint seed: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp fingerprint seed: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp fingerprint seed: %w", err)
	}
	if err := os.Rename(tmpPath, seedPath); err != nil {
		return fmt.Errorf("commit fingerprint seed: %w", err)
	}
	cleanup = false
	return nil
}

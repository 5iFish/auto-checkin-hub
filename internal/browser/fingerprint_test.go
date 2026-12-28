package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveFingerprintPlatform(t *testing.T) {
	cases := []struct {
		configured string
		goos       string
		want       string
	}{
		{"", "linux", "windows"},
		{"", "windows", "windows"},
		{"", "darwin", "macos"},
		{"off", "linux", ""},
		{" OFF ", "darwin", ""},
		{"windows", "darwin", "windows"},
		{"MacOS", "linux", "macos"},
		{"linux", "linux", "linux"},
	}
	for _, tc := range cases {
		if got := resolveFingerprintPlatform(tc.configured, tc.goos); got != tc.want {
			t.Fatalf("resolveFingerprintPlatform(%q, %q) = %q, want %q", tc.configured, tc.goos, got, tc.want)
		}
	}
}

func TestEnsureProfileFingerprintSeedPersistencePermissionsAndIsolation(t *testing.T) {
	root := t.TempDir()
	profileA := filepath.Join(root, "profile-a")

	seedA1, err := ensureProfileFingerprintSeed(profileA)
	if err != nil {
		t.Fatalf("first ensureProfileFingerprintSeed failed: %v", err)
	}
	if seedA1 < fingerprintSeedMin || seedA1 > fingerprintSeedMax {
		t.Fatalf("seed out of range [%d,%d]: %d", fingerprintSeedMin, fingerprintSeedMax, seedA1)
	}

	seedPath := filepath.Join(profileA, fingerprintSeedFile)
	info, err := os.Stat(seedPath)
	if err != nil {
		t.Fatalf("stat seed file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("seed file mode = %04o, want 0600", got)
	}

	// Reopening the same profile must reuse the exact persisted seed.
	seedA2, err := ensureProfileFingerprintSeed(profileA)
	if err != nil {
		t.Fatalf("second ensureProfileFingerprintSeed failed: %v", err)
	}
	if seedA1 != seedA2 {
		t.Fatalf("seed drifted for same profile: first=%d second=%d", seedA1, seedA2)
	}

	// Distinct profiles must receive independent seeds (not a single shared constant).
	seen := map[int]bool{seedA1: true}
	for i := 0; i < 8; i++ {
		dir := filepath.Join(root, "profile-other-"+string(rune('a'+i)))
		seed, err := ensureProfileFingerprintSeed(dir)
		if err != nil {
			t.Fatalf("profile %d seed failed: %v", i, err)
		}
		if seed < fingerprintSeedMin || seed > fingerprintSeedMax {
			t.Fatalf("profile %d seed out of range: %d", i, seed)
		}
		seen[seed] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected independent seeds across profiles, got only %v", seen)
	}
}

func TestEnsureProfileFingerprintSeedRegeneratesCorruptValues(t *testing.T) {
	corruptCases := []string{
		"",
		"   \n",
		"not-a-number\n",
		"9999\n",
		"100000\n",
		"-12345\n",
		"+12345\n",
		"12345abc\n",
	}
	for _, raw := range corruptCases {
		dir := t.TempDir()
		seedPath := filepath.Join(dir, fingerprintSeedFile)
		if err := os.WriteFile(seedPath, []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
		seed, err := ensureProfileFingerprintSeed(dir)
		if err != nil {
			t.Fatalf("corrupt seed %q failed recovery: %v", raw, err)
		}
		if seed < fingerprintSeedMin || seed > fingerprintSeedMax {
			t.Fatalf("regenerated seed out of range for %q: %d", raw, seed)
		}
		data, err := os.ReadFile(seedPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(data), "\n") {
			t.Fatalf("expected newline-terminated seed file, got %q", string(data))
		}
		info, err := os.Stat(seedPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("regenerated seed mode = %04o, want 0600", got)
		}
	}
}

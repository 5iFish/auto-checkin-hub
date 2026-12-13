package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestRFC6238OfficialVectors(t *testing.T) {
	vectors := []struct {
		algorithm Algorithm
		secret    string
		want      []string
	}{
		{SHA1, "12345678901234567890", []string{"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"}},
		{SHA256, "12345678901234567890123456789012", []string{"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"}},
	}
	times := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	for _, vector := range vectors {
		secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(vector.secret))
		for i, unixTime := range times {
			got, err := GenerateAt(secret, time.Unix(unixTime, 0), Options{Algorithm: vector.algorithm, Digits: 8, Period: 30 * time.Second})
			if err != nil {
				t.Fatalf("%s vector at %d: %v", vector.algorithm, unixTime, err)
			}
			if got != vector.want[i] {
				t.Errorf("%s vector at %d = %s, want %s", vector.algorithm, unixTime, got, vector.want[i])
			}
		}
	}
}

func TestGeneratorUsesInjectedClockAndLooseBase32(t *testing.T) {
	secret := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890")))
	g := New(Options{Digits: 6})
	g.Now = func() time.Time { return time.Unix(59, 0) }
	got, err := g.Generate("  " + secret[:4] + "-" + secret[4:] + "=\n")
	if err != nil {
		t.Fatal(err)
	}
	if got != "287082" {
		t.Fatalf("got %s, want 287082", got)
	}
}

func TestRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name    string
		secret  string
		options Options
		at      time.Time
	}{
		{"empty secret", "", Options{}, time.Unix(59, 0)},
		{"invalid base32", "not*base32", Options{}, time.Unix(59, 0)},
		{"unsupported digits", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Options{Digits: 7}, time.Unix(59, 0)},
		{"unsupported hash", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Options{Algorithm: "MD5"}, time.Unix(59, 0)},
		{"pre-epoch time", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Options{}, time.Unix(-1, 0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := GenerateAt(tc.secret, tc.at, tc.options); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

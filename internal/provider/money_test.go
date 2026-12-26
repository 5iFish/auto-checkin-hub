package provider

import "testing"

func TestFormatMoneyString(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"0", "0.00", true},
		{"-0", "0.00", true},
		{"-0.004", "0.00", true},
		{"2", "2.00", true},
		{"2.5", "2.50", true},
		{"0.125", "0.13", true},
		{"1.005", "1.01", true},
		{"1.235", "1.24", true},
		{"1.236", "1.24", true},
		{"2.675", "2.68", true},
		{"35.855", "35.86", true},
		{"-0.125", "-0.13", true},
		{"-1.005", "-1.01", true},
		{" 1.005 ", "1.01", true},
		{"1e-2", "0.01", true},
		{"1.25e-1", "0.13", true},
		{"", "", false},
		{"   ", "", false},
		{"NaN", "", false},
		{"Inf", "", false},
		{"-Inf", "", false},
		{"abc", "", false},
	}
	for _, tc := range cases {
		got, ok := FormatMoneyString(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("FormatMoneyString(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestFormatMoneyRatio(t *testing.T) {
	cases := []struct {
		num   int64
		denom int64
		want  string
	}{
		{0, 1_000_000, "0.00"},
		{2_000_000, 1_000_000, "2.00"},
		{2_500_000, 1_000_000, "2.50"},
		{125_000, 1_000_000, "0.13"},
		{1_005_000, 1_000_000, "1.01"},
		{1_235_000, 1_000_000, "1.24"},
		{2_675_000, 1_000_000, "2.68"},
		{35_855_000, 1_000_000, "35.86"},
		{-125_000, 1_000_000, "-0.13"},
		{-4_000, 1_000_000, "0.00"},
		{1, 8, "0.13"},
		{100, 0, ""},
		{100, -10, ""},
	}
	for _, tc := range cases {
		if got := FormatMoneyRatio(tc.num, tc.denom); got != tc.want {
			t.Errorf("FormatMoneyRatio(%d, %d) = %q, want %q", tc.num, tc.denom, got, tc.want)
		}
	}
}

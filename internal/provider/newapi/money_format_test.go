package newapi

import "testing"

func TestFormatCreditAmountTwoDecimals(t *testing.T) {
	cases := map[string]string{
		"0":       "",
		"2":       "$2.00",
		"2.5":     "$2.50",
		"0.125":   "$0.13",
		"1.005":   "$1.01",
		"1.236":   "$1.24",
		"1.235":   "$1.24",
		"2.675":   "$2.68",
		"35.855":  "$35.86",
		"NaN":     "",
		"Inf":     "",
		"invalid": "",
	}
	for raw, want := range cases {
		if got := formatCreditAmount(raw); got != want {
			t.Errorf("formatCreditAmount(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestFormatQuotaDecimalHalfUp(t *testing.T) {
	cases := []struct {
		value   int64
		perUnit int64
		want    string
	}{
		{0, 500_000, "0.00"},
		{125_000, 1_000_000, "0.13"},
		{1_005_000, 1_000_000, "1.01"},
		{1_235_000, 1_000_000, "1.24"},
		{2_675_000, 1_000_000, "2.68"},
		{35_855_000, 1_000_000, "35.86"},
		{62_500, 500_000, "0.13"},
		{1_250_000, 500_000, "2.50"},
		{500, 0, "500 quota"},
	}
	for _, tc := range cases {
		if got := formatQuotaDecimal(tc.value, tc.perUnit); got != tc.want {
			t.Errorf("formatQuotaDecimal(%d, %d) = %q, want %q", tc.value, tc.perUnit, got, tc.want)
		}
	}
}

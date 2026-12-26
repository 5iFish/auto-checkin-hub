package newapi

import "testing"

func TestFormatCreditAmountTwoDecimals(t *testing.T) {
	cases := map[string]string{
		"0": "",
		"2": "$2.00",
		"2.5": "$2.50",
		"1.236": "$1.24",
		"1.235": "$1.24",
		"invalid": "",
	}
	for raw, want := range cases {
		if got := formatCreditAmount(raw); got != want {
			t.Errorf("formatCreditAmount(%q) = %q, want %q", raw, got, want)
		}
	}
}

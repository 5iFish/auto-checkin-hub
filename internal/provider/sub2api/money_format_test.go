package sub2api

import (
	"math"
	"testing"
)

func TestMoneyDisplayHasTwoDecimalPlaces(t *testing.T) {
	cases := []struct {
		name  string
		value any
		units int64
		want  string
	}{
		{"zero", 0, 0, "0.00"},
		{"integer", 2, 2_000_000, "2.00"},
		{"one decimal", 2.5, 2_500_000, "2.50"},
		{"round up", 1.236, 1_236_000, "1.24"},
		{"half cent", 0.125, 125_000, "0.13"},
		{"binary float half 1.005", 1.005, 1_005_000, "1.01"},
		{"half 1.235", 1.235, 1_235_000, "1.24"},
		{"half 2.675", 2.675, 2_675_000, "2.68"},
		{"half 35.855", 35.855, 35_855_000, "35.86"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatBalance(tc.value); got != tc.want {
				t.Errorf("formatBalance(%v) = %q, want %q", tc.value, got, tc.want)
			}
			if got := moneyDisplayString(tc.units); got != tc.want {
				t.Errorf("moneyDisplayString(%d) = %q, want %q", tc.units, got, tc.want)
			}
		})
	}
	for _, invalid := range []any{math.NaN(), math.Inf(1), math.Inf(-1), "", "bad"} {
		if got := formatBalance(invalid); got != "" {
			t.Fatalf("invalid amount %v should be omitted, got %q", invalid, got)
		}
	}
}

package sub2api

import (
	"math"
	"testing"
)

func TestMoneyDisplayHasTwoDecimalPlaces(t *testing.T) {
	cases := []struct {
		name string
		value any
		units int64
		want string
	}{
		{"zero", 0, 0, "0.00"},
		{"integer", 2, 2_000_000, "2.00"},
		{"one decimal", 2.5, 2_500_000, "2.50"},
		{"round up", 1.236, 1_236_000, "1.24"},
		{"half cent", 0.125, 125_000, "0.13"},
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
	if got := formatBalance(math.NaN()); got != "" {
		t.Fatalf("non-finite amount should be omitted, got %q", got)
	}
}

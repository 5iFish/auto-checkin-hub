package provider

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// FormatMoneyString parses a finite decimal string and formats it to 2 decimal
// places using exact decimal round-half-up (away from zero on ties).
func FormatMoneyString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", false
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return "", false
	}
	return formatMoneyRat(r), true
}

// FormatMoneyRatio formats numerator/denominator to 2 decimal places using
// exact rational round-half-up (away from zero on ties). Returns "" when
// denominator <= 0.
func FormatMoneyRatio(numerator, denominator int64) string {
	if denominator <= 0 {
		return ""
	}
	return formatMoneyRat(big.NewRat(numerator, denominator))
}

func formatMoneyRat(r *big.Rat) string {
	neg := r.Sign() < 0
	abs := new(big.Rat).Abs(r)
	scaled := new(big.Rat).Mul(abs, big.NewRat(100, 1))
	num := scaled.Num()
	denom := scaled.Denom()
	quo, rem := new(big.Int).QuoRem(num, denom, new(big.Int))
	twiceRem := new(big.Int).Lsh(rem, 1)
	if twiceRem.Cmp(denom) >= 0 {
		quo.Add(quo, big.NewInt(1))
	}
	if quo.Sign() == 0 {
		return "0.00"
	}
	dollars, cents := new(big.Int).QuoRem(quo, big.NewInt(100), new(big.Int))
	if neg {
		return fmt.Sprintf("-%s.%02d", dollars.String(), cents.Int64())
	}
	return fmt.Sprintf("%s.%02d", dollars.String(), cents.Int64())
}

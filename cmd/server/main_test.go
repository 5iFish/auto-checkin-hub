package main

import "testing"

func TestEnvBoolDefaultStealth(t *testing.T) {
	t.Setenv("ACH_BROWSER_STEALTH", "")
	if !envBoolDefault("ACH_BROWSER_STEALTH", true) {
		t.Fatal("ACH_BROWSER_STEALTH should default to true when empty")
	}
	t.Setenv("ACH_BROWSER_STEALTH", "false")
	if envBoolDefault("ACH_BROWSER_STEALTH", true) {
		t.Fatal("ACH_BROWSER_STEALTH=false should disable stealth")
	}
	t.Setenv("ACH_BROWSER_STEALTH", "0")
	if envBoolDefault("ACH_BROWSER_STEALTH", true) {
		t.Fatal("ACH_BROWSER_STEALTH=0 should disable stealth")
	}
	t.Setenv("ACH_BROWSER_STEALTH", "true")
	if !envBoolDefault("ACH_BROWSER_STEALTH", false) {
		t.Fatal("ACH_BROWSER_STEALTH=true should enable stealth")
	}
}

func TestFormatNotificationRewardPreservesUnit(t *testing.T) {
	cases := map[string]string{
		"":             "",
		"$5.00":        "$5.00",
		"5.00":         "$5.00",
		"500000 quota": "500000 quota",
		"0.125 USD":    "0.125 USD",
	}
	for in, want := range cases {
		if got := formatNotificationReward(in); got != want {
			t.Fatalf("formatNotificationReward(%q) = %q, want %q", in, got, want)
		}
	}
}

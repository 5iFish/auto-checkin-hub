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

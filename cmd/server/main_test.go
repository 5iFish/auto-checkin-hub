package main

import (
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/config"
)

func TestEnvBoolDefaultStealth(t *testing.T) {
	for value, want := range map[string]bool{"": true, "false": false, "0": false, "true": true, "off": false, " YES ": true} {
		cfg, err := config.LoadWithEnvironment("", func(key string) (string, bool) {
			if key == "ACH_BROWSER_STEALTH" {
				return value, true
			}
			return "", false
		})
		if err != nil || cfg.Browser.Stealth != want {
			t.Errorf("ACH_BROWSER_STEALTH=%q: got %t, want %t (err %v)", value, cfg.Browser.Stealth, want, err)
		}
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

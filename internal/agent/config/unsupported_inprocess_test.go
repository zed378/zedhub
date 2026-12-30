//go:build windows || darwin

package config

import (
	"errors"
	"net/netip"
	"testing"
)

func TestSettingsOfLinuxOnly(t *testing.T) {
	for name, cfg := range map[string]Config{
		"route":           {AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		"exit":            {AdvertiseExit: []string{FamilyIPv4}},
		"DNS of systemd":  {DNSMode: DNSModeResolved},
		"DNS in the file": {DNSMode: DNSModeFile},
	} {
		if err := checkSupported(&cfg); !errors.Is(err, ErrUnsupportedSetting) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, mode := range []string{DNSModeAuto, DNSModeNone} {
		if err := checkSupported(&Config{DNSMode: mode}); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

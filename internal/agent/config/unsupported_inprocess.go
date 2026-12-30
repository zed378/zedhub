//go:build windows || darwin

package config

import "errors"

// ErrUnsupportedSetting names the settings that only the Linux agent has (PG-62).
var ErrUnsupportedSetting = errors.New("advertiseRoutes, advertiseExit and the dnsMode values systemd-resolved and resolv.conf are supported on Linux only")

func checkSupported(cfg *Config) error {
	if len(cfg.AdvertiseRoutes) != 0 || len(cfg.AdvertiseExit) != 0 || cfg.DNSMode == DNSModeResolved || cfg.DNSMode == DNSModeFile {
		return ErrUnsupportedSetting
	}
	return nil
}

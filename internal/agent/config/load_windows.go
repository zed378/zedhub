//go:build windows

package config

import (
	"errors"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

// ErrUnsupportedSetting names the settings that the Windows agent lacks (PG-62).
var ErrUnsupportedSetting = errors.New("advertiseRoutes, advertiseExit and the dnsMode values systemd-resolved and resolv.conf are not supported on Windows")

func loadFile(path string) (*Config, error) {
	data, err := winfile.ReadPrivate(path, maxConfigBytes)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if len(cfg.AdvertiseRoutes) != 0 || len(cfg.AdvertiseExit) != 0 || cfg.DNSMode == DNSModeResolved || cfg.DNSMode == DNSModeFile {
		return nil, ErrUnsupportedSetting
	}
	if cfg.ProxyFile != "" {
		if _, err := winfile.ReadShared(cfg.ProxyFile, maxConfigBytes); err != nil {
			return nil, ErrInvalidConfig
		}
	}
	state, err := winfile.OpenProtected(cfg.StateDir, false)
	if err != nil || state.Close() != nil || loadTrust(cfg) != nil {
		return nil, ErrInvalidConfig
	}
	return cfg, nil
}

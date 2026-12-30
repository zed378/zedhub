//go:build windows

package config

import (
	"github.com/zed378/zedhub/internal/agent/winfile"
)

func loadFile(path string) (*Config, error) {
	data, err := winfile.ReadPrivate(path, maxConfigBytes)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if err := checkSupported(cfg); err != nil {
		return nil, err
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

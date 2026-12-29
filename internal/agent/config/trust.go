package config

import "github.com/zed378/zedhub/internal/agent/cafile"

// loadTrust reads the CA bundles that the configuration names.
func loadTrust(cfg *Config) (err error) {
	// ADR-102 requires complete content validation, not just safe metadata.
	// Retain this exact bundle for bootstrap rather than reopening its path.
	if cfg.rootCAs, err = cafile.Load(cfg.CAFile); err != nil {
		return err
	}
	// ADR-177: a configured relay bundle must load; there is no fallback to the
	// system roots.
	if cfg.RelayCAFile != "" {
		cfg.relayRootCAs, err = cafile.Load(cfg.RelayCAFile)
	}
	return err
}

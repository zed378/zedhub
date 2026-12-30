//go:build linux || windows || darwin

package control

import "fmt"

// loadProxyFiles leaves the protection of the files to read. A private file is
// one that nobody else may even read.
func loadProxyFiles(configPath, credsPath string, read func(path string, limit int64, private bool) ([]byte, error)) (*ProxyConfig, error) {
	cfgBytes, err := read(configPath, maxProxyConfigBytes, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidProxyConfig, err)
	}
	defer clear(cfgBytes)
	parsed, err := parseProxyFile(cfgBytes)
	if err != nil {
		return nil, ErrInvalidProxyConfig
	}
	// Keep the existing argument callable, but never let it override JSON (ADR-093).
	if credsPath != "" && credsPath != parsed.credentialsFile {
		return nil, ErrInvalidProxyConfig
	}
	credsPath = parsed.credentialsFile
	var creds *ProxyCredentials
	if credsPath != "" {
		credBytes, err := read(credsPath, maxProxyCredsBytes, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidProxyConfig, err)
		}
		defer clear(credBytes)
		creds, err = ParseProxyCredentials(credBytes)
		if err != nil {
			return nil, err
		}
	}
	return ParseProxyConfig(cfgBytes, creds)
}

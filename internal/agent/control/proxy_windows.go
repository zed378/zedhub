//go:build windows

package control

import "github.com/zed378/zedhub/internal/agent/winfile"

// LoadProxyConfig loads the proxy configuration, which only SYSTEM and
// Administrators can change, and its credentials, which only they can read
// (ADR-081, ADR-218).
func LoadProxyConfig(configPath, credsPath string) (*ProxyConfig, error) {
	return loadProxyFiles(configPath, credsPath, func(path string, limit int64, private bool) ([]byte, error) {
		if private {
			return winfile.ReadPrivate(path, limit)
		}
		return winfile.ReadShared(path, limit)
	})
}

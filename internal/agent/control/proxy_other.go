//go:build !linux && !windows && !darwin

package control

// LoadProxyConfig returns an explicit unsupported-platform error on other
// builds until platform-protected proxy configuration custody is defined (PG-15).
func LoadProxyConfig(string, string) (*ProxyConfig, error) {
	return nil, ErrUnsupportedProxyConfig
}

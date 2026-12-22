//go:build !linux

package identity

// LoadOrCreate returns an explicit unsupported-platform error on non-Linux hosts.
func LoadOrCreate(_ string) (Identity, error) {
	return Identity{}, ErrUnsupportedPlatform
}

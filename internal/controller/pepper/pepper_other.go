//go:build !linux

package pepper

// LoadFile returns an explicit unsupported-platform error on non-Linux hosts.
func LoadFile(_, _ string) (Secret, error) {
	return Secret{}, ErrUnsupportedPlatform
}

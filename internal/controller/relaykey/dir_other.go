//go:build !linux

package relaykey

// Dir has no custody support on this platform; Open always fails.
type Dir struct{}

// Open returns an explicit unsupported-platform error on non-Linux hosts.
func Open(_, _ string) (*Dir, error) {
	return nil, ErrUnsupportedPlatform
}

// Generate returns an explicit unsupported-platform error on non-Linux hosts.
func (*Dir) Generate() (Key, [KeyIDSize]byte, error) {
	return Key{}, [KeyIDSize]byte{}, ErrUnsupportedPlatform
}

// Load returns an explicit unsupported-platform error on non-Linux hosts.
func (*Dir) Load(_ [KeyIDSize]byte) (Key, error) {
	return Key{}, ErrUnsupportedPlatform
}

// Remove returns an explicit unsupported-platform error on non-Linux hosts.
func (*Dir) Remove(_ [KeyIDSize]byte) error {
	return ErrUnsupportedPlatform
}

// List returns an explicit unsupported-platform error on non-Linux hosts.
func (*Dir) List() ([][KeyIDSize]byte, int, error) {
	return nil, 0, ErrUnsupportedPlatform
}

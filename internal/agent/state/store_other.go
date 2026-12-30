//go:build !linux && !windows && !darwin

package state

// FileStore is unavailable outside Linux in P1.
type FileStore struct{}

// Initialize returns ErrUnsupportedPlatform outside Linux in P1 (ADR-108).
func (*FileStore) Initialize(ExpectedBinding, bool) error {
	return ErrUnsupportedPlatform
}

// OpenFileStore returns ErrUnsupportedPlatform on non-Linux operating systems.
func OpenFileStore(string) (*FileStore, error) {
	return nil, ErrUnsupportedPlatform
}

// CurrentBootID returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) CurrentBootID() ([16]byte, error) {
	return [16]byte{}, ErrUnsupportedPlatform
}

// Load returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) Load(ExpectedBinding, bool) (*Record, bool, error) {
	return nil, false, ErrUnsupportedPlatform
}

// Save returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) Save(Record) error {
	return ErrUnsupportedPlatform
}

// AdoptNodeKey returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) AdoptNodeKey(ExpectedBinding) error {
	return ErrUnsupportedPlatform
}

// Invalidate returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) Invalidate() error {
	return ErrUnsupportedPlatform
}

// LoadExit returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) LoadExit() (*ExitChoice, error) { return nil, ErrUnsupportedPlatform }

// SaveExit returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) SaveExit(ExitChoice) error { return ErrUnsupportedPlatform }

// ClearExit returns ErrUnsupportedPlatform on non-Linux operating systems.
func (*FileStore) ClearExit() error { return ErrUnsupportedPlatform }

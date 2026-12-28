//go:build windows

package keys

// LoadOrCreate is intentionally unavailable until SG-10 defines protected
// Windows key storage. P1 does not fall back to unprotected files.
func LoadOrCreate(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

// StageNext refuses key rotation until protected Windows storage is defined
// (SG-10, ADR-038).
func (*Identity) StageNext(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

// CommitNext refuses key rotation until protected Windows storage is defined
// (SG-10, ADR-038).
func CommitNext(string, [32]byte) error {
	return ErrUnsupportedStorage
}

// DiscardNext refuses key rotation until protected Windows storage is defined
// (SG-10, ADR-038).
func DiscardNext(string) error {
	return ErrUnsupportedStorage
}

// NextStaged reports no waiting keys: this platform cannot stage any.
func NextStaged(string) (bool, error) {
	return false, nil
}

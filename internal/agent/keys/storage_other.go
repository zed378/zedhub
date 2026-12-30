//go:build !linux && !windows && !darwin

package keys

// LoadOrCreate refuses storage until protected custody is implemented for this
// platform in P4 (P1-02, ADR-038); portable callers must never fall back to files
// without the approved ownership and permission boundary.
func LoadOrCreate(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

// StageNext refuses key rotation until protected storage is implemented for
// this platform (SG-10, ADR-038).
func (*Identity) StageNext(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

// CommitNext refuses key rotation until protected storage is implemented for
// this platform (SG-10, ADR-038).
func CommitNext(string, [32]byte) error {
	return ErrUnsupportedStorage
}

// DiscardNext refuses key rotation until protected storage is implemented for
// this platform (SG-10, ADR-038).
func DiscardNext(string) error {
	return ErrUnsupportedStorage
}

// NextStaged reports no waiting keys: this platform cannot stage any.
func NextStaged(string) (bool, error) {
	return false, nil
}

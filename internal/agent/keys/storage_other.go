//go:build !linux && !windows

package keys

// LoadOrCreate refuses storage until protected custody is implemented for this
// platform in P4 (P1-02, ADR-038); portable callers must never fall back to files
// without the approved ownership and permission boundary.
func LoadOrCreate(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

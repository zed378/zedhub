//go:build windows

package keys

// LoadOrCreate is intentionally unavailable until SG-10 defines protected
// Windows key storage. P1 does not fall back to unprotected files.
func LoadOrCreate(string) (*Identity, error) {
	return nil, ErrUnsupportedStorage
}

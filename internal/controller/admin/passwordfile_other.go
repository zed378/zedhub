//go:build !linux

package admin

// readPasswordFile refuses --password-file on non-Linux hosts where owner,
// mode, and O_NOFOLLOW checks cannot be enforced (ADR-076, AB-20).
func readPasswordFile(_ string) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}

//go:build windows

package cafile

import (
	"crypto/x509"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

// Load reads a bundle that only SYSTEM and Administrators can change, then
// validates all of it (ADR-102, ADR-218).
func Load(path string) (*x509.CertPool, error) {
	data, err := winfile.ReadShared(path, MaxBytes)
	if err != nil {
		return nil, ErrUnsafeFile
	}
	return parse(data)
}

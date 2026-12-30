//go:build !linux && !windows && !darwin

package cafile

import "crypto/x509"

// Load fails explicitly outside Linux; P1 must not substitute weaker file
// protection or system trust when ADR-102 cannot be enforced (AB-10).
func Load(string) (*x509.CertPool, error) {
	return nil, ErrUnsupportedPlatform
}

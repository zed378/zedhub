// Package cafile loads the explicit agent trust bundle without a system-trust
// fallback, as required by ADR-102 and AB-10.
package cafile

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// MaxBytes bounds the complete PEM bundle before parsing (ADR-102).
const MaxBytes = 64 << 10

var (
	// ErrInvalidBundle deliberately omits input and parser details (AB-21).
	ErrInvalidBundle = errors.New("invalid agent CA bundle")
	// ErrUnsafeFile omits paths and OS errors that may contain credentials (AB-21).
	ErrUnsafeFile = errors.New("agent CA file unavailable or unsafe")
	// ErrUnsupportedPlatform keeps the P1 Linux-only boundary explicit.
	ErrUnsupportedPlatform = errors.New("agent CA file loading is unsupported on this operating system")
)

func parse(data []byte) (*x509.CertPool, error) {
	if len(data) == 0 || len(data) > MaxBytes {
		return nil, ErrInvalidBundle
	}
	pool := x509.NewCertPool()
	count := 0
	for {
		data = bytes.Trim(data, " \t\r\n")
		if len(data) == 0 {
			break
		}
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		if !bytes.HasPrefix(data, []byte(begin)) {
			return nil, ErrInvalidBundle
		}
		endAt := bytes.Index(data, []byte(end))
		if endAt < len(begin) {
			return nil, ErrInvalidBundle
		}
		// pem.Decode skips malformed blocks and arbitrary leading text. Isolate
		// exactly one block so it cannot hide invalid content (ADR-102, AB-10).
		if bytes.Contains(data[len(begin):endAt], []byte("-----BEGIN")) {
			return nil, ErrInvalidBundle
		}
		blockEnd := endAt + len(end)
		block, rest := pem.Decode(data[:blockEnd])
		if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrInvalidBundle
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, ErrInvalidBundle
		}
		pool.AddCert(cert)
		count++
		data = data[blockEnd:]
	}
	if count == 0 {
		return nil, ErrInvalidBundle
	}
	return pool, nil
}

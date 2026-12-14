// Package preauthkey defines the opaque ADR-072 pre-auth credential form used
// by P1-05 enrollment. It stays private so controller and agent code share the
// representation without adding a public compatibility contract.
package preauthkey

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	prefix       = "zhpa_"
	keySize      = 32
	maxWireBytes = 128
)

var (
	// ErrInvalid reports malformed input without echoing credentials (AB-21).
	ErrInvalid = errors.New("invalid pre-auth key")
	// ErrGeneration reports a random-source failure without leaking key data (AB-21).
	ErrGeneration = errors.New("pre-auth key generation failed")
)

// Key holds one pre-auth secret. Formatters and slog are redacted to prevent
// incidental credential disclosure (AB-21).
type Key struct {
	// Two pointer levels: fmt skips redaction methods on unexported containing
	// fields, and reflection must then reach only an address (AB-21).
	secret **[keySize]byte
}

// Generate creates an ADR-072 key from crypto/rand.Reader and keeps source
// errors generic so diagnostics cannot expose credential data (AB-21).
func Generate() (Key, error) {
	return generate(rand.Reader)
}

func generate(source io.Reader) (Key, error) {
	value := new([keySize]byte)
	if _, err := io.ReadFull(source, value[:]); err != nil {
		clear(value[:])
		return Key{}, ErrGeneration
	}
	return Key{secret: &value}, nil
}

// Parse accepts only the canonical ADR-072 form and checks the size cap before
// examining the input further, bounding work on malformed credentials (AB-04).
func Parse(input string) (Key, error) {
	if len(input) > maxWireBytes {
		return Key{}, ErrInvalid
	}
	if len(input) != len(prefix)+base64.RawURLEncoding.EncodedLen(keySize) || !strings.HasPrefix(input, prefix) {
		return Key{}, ErrInvalid
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(input[len(prefix):])
	if err != nil {
		return Key{}, ErrInvalid
	}
	defer clear(decoded)
	if len(decoded) != keySize || prefix+base64.RawURLEncoding.EncodeToString(decoded) != input {
		return Key{}, ErrInvalid
	}

	value := new([keySize]byte)
	copy(value[:], decoded)
	return Key{secret: &value}, nil
}

// WireValue explicitly returns the ADR-072 wire representation for P1-05
// issuance or transport; callers must never log it (AB-21). The zero Key holds
// no secret and yields an empty string.
func (key Key) WireValue() string {
	if key.secret == nil || *key.secret == nil {
		return ""
	}
	return prefix + base64.RawURLEncoding.EncodeToString((*key.secret)[:])
}

// String redacts the secret from ordinary formatting (AB-21).
func (Key) String() string { return "[REDACTED]" }

// GoString redacts the secret from Go-syntax formatting (AB-21).
func (Key) GoString() string { return "[REDACTED]" }

// Format redacts the secret for every fmt format verb (AB-21).
func (Key) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[REDACTED]")
}

// LogValue redacts the secret when a key is passed to slog (AB-21).
func (Key) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

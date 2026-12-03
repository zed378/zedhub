// Package pepper implements ADR-076 validation and loading of the controller's
// 32-byte pre-auth lookup pepper file without exposing secret bytes in diagnostics.
package pepper

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const (
	// Size is the exact byte length of the ADR-076 pre-auth pepper file.
	Size = 32
)

var (
	// ErrUnsupportedPlatform is returned when controller host pepper checks run on non-Linux hosts.
	ErrUnsupportedPlatform = errors.New("controller pepper verification is supported only on Linux")
	// ErrInvalidConfig indicates a missing or unsafe pepper path configuration (AB-21 safe).
	ErrInvalidConfig = errors.New("invalid pepper file configuration")
	// ErrInvalidFile indicates the pepper file is missing, wrong size, or has unsafe type/ownership/mode.
	ErrInvalidFile = errors.New("pepper file missing, wrong size, or unsafe permissions")
)

// Secret holds the 32-byte controller pepper behind two pointer levels so fmt and
// reflection cannot expose the secret even inside an unexported field (AB-21).
type Secret struct {
	value **[Size]byte
}

// FromBytes wraps a 32-byte array in an unprintable Secret.
func FromBytes(b [Size]byte) Secret {
	copied := new([Size]byte)
	*copied = b
	return Secret{value: &copied}
}

// Bytes returns a copy of the 32-byte pepper and true if initialized.
func (s Secret) Bytes() ([Size]byte, bool) {
	if s.value == nil || *s.value == nil {
		return [Size]byte{}, false
	}
	return **s.value, true
}

// String redacts the secret from ordinary formatting (AB-21).
func (Secret) String() string { return "[REDACTED]" }

// GoString redacts the secret from Go-syntax formatting (AB-21).
func (Secret) GoString() string { return "[REDACTED]" }

// Format redacts the secret for every fmt format verb (AB-21).
func (Secret) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[REDACTED]")
}

// LogValue redacts the secret when passed to slog (AB-21).
func (Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

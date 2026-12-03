// Package store defines the backend-agnostic persistence contract for zedhub-controller.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// CanonicalIDLength is the exact length of a lowercase hyphenated RFC 9562 UUID string (ADR-062).
	CanonicalIDLength = 36
)

// ID is a 16-byte random UUID identifier stored as a BLOB in SQLite (ADR-061)
// and formatted strictly as a lowercase hyphenated RFC 9562 UUID string (ADR-062).
type ID [16]byte

// NewID generates a random RFC 9562 version 4 UUID using crypto/rand.
func NewID() (ID, error) {
	var id ID
	if _, err := rand.Read(id[:]); err != nil {
		return ID{}, fmt.Errorf("generate uuid: %w", err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id, nil
}

// ParseID parses a canonical 36-character lowercase hyphenated RFC 9562 UUID string.
// Any non-canonical form, including uppercase hex digits, is rejected without normalization (ADR-062).
func ParseID(s string) (ID, error) {
	if len(s) != CanonicalIDLength {
		return ID{}, fmt.Errorf("%w: invalid identifier length", ErrInvalidInput)
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ID{}, fmt.Errorf("%w: invalid identifier format", ErrInvalidInput)
	}

	var id ID
	var hexBuf [32]byte
	j := 0
	for i := 0; i < CanonicalIDLength; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ID{}, fmt.Errorf("%w: identifier must be lowercase hexadecimal", ErrInvalidInput)
		}
		hexBuf[j] = c
		j++
	}
	if _, err := hex.Decode(id[:], hexBuf[:]); err != nil {
		return ID{}, errors.Join(ErrInvalidInput, errors.New("decode identifier"))
	}
	return id, nil
}

// String formats id as a lowercase hyphenated RFC 9562 UUID string (ADR-062).
func (id ID) String() string {
	var out [CanonicalIDLength]byte
	hex.Encode(out[0:8], id[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], id[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], id[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], id[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], id[10:16])
	return string(out[:])
}

// IsZero reports whether id is the all-zero identifier.
func (id ID) IsZero() bool {
	return id == ID{}
}

// Bytes returns a copy of the 16-byte identifier slice.
func (id ID) Bytes() []byte {
	b := make([]byte, len(id))
	copy(b, id[:])
	return b
}

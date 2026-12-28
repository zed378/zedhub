// Package joincode makes and reads the short code that a device shows for a
// login, and the fingerprint that the user compares (ADR-205, ADR-206).
package joincode

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// alphabet has 32 characters without 0, 1, I and O, which are easy to confuse.
	alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	symbols  = 8
	// Length includes the dash of XXXX-XXXX.
	Length = symbols + 1
	// maxInput allows spaces and other dashes that a person may type.
	maxInput = 32

	macDomain         = "zedhub/join-code/v1\x00"
	fingerprintDomain = "zedhub/machine-fingerprint/v1\x00"
)

// ErrInvalid never repeats the input (AB-21).
var ErrInvalid = errors.New("invalid login code")

// New returns a random code with 40 bits.
func New() (string, error) {
	var raw [symbols]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("make a login code: %w", err)
	}
	var out strings.Builder
	for i, b := range raw {
		if i == symbols/2 {
			out.WriteByte('-')
		}
		out.WriteByte(alphabet[b%32]) // 256 is a multiple of 32, so there is no bias.
	}
	return out.String(), nil
}

// IsCanonical reports whether code has exactly the form that New returns.
func IsCanonical(code string) bool {
	got, err := Parse(code)
	return err == nil && got == code
}

// Parse reads what a person typed: any case, with or without spaces and dashes.
func Parse(input string) (string, error) {
	if len(input) > maxInput {
		return "", ErrInvalid
	}
	var out strings.Builder
	n := 0
	for _, c := range []byte(input) {
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if n == symbols || strings.IndexByte(alphabet, c) < 0 {
			return "", ErrInvalid
		}
		if n == symbols/2 {
			out.WriteByte('-')
		}
		out.WriteByte(c)
		n++
	}
	if n != symbols {
		return "", ErrInvalid
	}
	return out.String(), nil
}

// MAC is what the controller stores. A copy of the database alone does not
// allow to search for the code, because the pepper is missing.
func MAC(pepper [32]byte, code string) [32]byte {
	m := hmac.New(sha256.New, pepper[:])
	_, _ = m.Write([]byte(macDomain + code))
	return [32]byte(m.Sum(nil))
}

// Fingerprint names a machine key with 128 bits, in groups of four.
func Fingerprint(machinePubKey [32]byte) string {
	sum := sha256.Sum256(append([]byte(fingerprintDomain), machinePubKey[:]...))
	text := hex.EncodeToString(sum[:16])
	groups := make([]string, 0, len(text)/4)
	for i := 0; i < len(text); i += 4 {
		groups = append(groups, text[i:i+4])
	}
	return strings.Join(groups, "-")
}

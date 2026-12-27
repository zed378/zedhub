package totp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// RecoveryCodeEntropyBytes provides 80 random bits per recovery code (initial value).
	RecoveryCodeEntropyBytes = 10
	// RecoveryCodeNormalizedLen is the exact base32 length of an 80-bit code (initial value).
	RecoveryCodeNormalizedLen = 16
	// MaxRecoveryCodeInputLen bounds untrusted input before normalization (initial value).
	MaxRecoveryCodeInputLen = 64

	recoveryCodeSaltLen = 32
)

// NewRecoveryCodes generates store.RecoveryCodeCount one-time recovery codes
// formatted as XXXX-XXXX-XXXX-XXXX along with their salted SHA-256 verifiers.
func NewRecoveryCodes() ([]string, []store.RecoveryCode, error) {
	codes := make([]string, store.RecoveryCodeCount)
	verifiers := make([]store.RecoveryCode, store.RecoveryCodeCount)

	for i := range store.RecoveryCodeCount {
		id, err := store.NewID()
		if err != nil {
			return nil, nil, fmt.Errorf("generate recovery code id: %w", err)
		}

		var raw [RecoveryCodeEntropyBytes]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		var norm [RecoveryCodeNormalizedLen]byte
		unpaddedBase32.Encode(norm[:], raw[:])
		clear(raw[:])

		codes[i] = string(norm[0:4]) + "-" + string(norm[4:8]) + "-" + string(norm[8:12]) + "-" + string(norm[12:16])

		var salt [recoveryCodeSaltLen]byte
		if _, err := rand.Read(salt[:]); err != nil {
			clear(norm[:])
			return nil, nil, fmt.Errorf("generate recovery code salt: %w", err)
		}

		verifier := hashRecoveryCode(salt, norm)
		clear(norm[:])

		verifiers[i] = store.RecoveryCode{
			CodeID:   id,
			Salt:     salt,
			Verifier: verifier,
		}
	}

	return codes, verifiers, nil
}

// MatchRecoveryCode normalizes input and compares it against every entry in
// unused in constant time without early exit. Input longer than
// MaxRecoveryCodeInputLen bytes is rejected before any work.
func MatchRecoveryCode(input string, unused []store.RecoveryCode) (store.ID, bool) {
	normalized, ok := normalizeRecoveryCode(input)
	if !ok {
		return store.ID{}, false
	}
	defer clear(normalized[:])

	var matchedID store.ID
	matched := 0

	// Scan all entries without returning early to avoid revealing which slot matched.
	for _, entry := range unused {
		candidate := hashRecoveryCode(entry.Salt, normalized)
		eq := subtle.ConstantTimeCompare(candidate[:], entry.Verifier[:])
		subtle.ConstantTimeCopy(eq, matchedID[:], entry.CodeID[:])
		matched |= eq
	}

	return matchedID, matched == 1
}

// normalizeRecoveryCode strips ASCII spaces and hyphens, folds ASCII lowercase
// to uppercase, and enforces exactly RecoveryCodeNormalizedLen RFC 4648 base32 characters.
func normalizeRecoveryCode(input string) ([RecoveryCodeNormalizedLen]byte, bool) {
	var out [RecoveryCodeNormalizedLen]byte
	if len(input) > MaxRecoveryCodeInputLen {
		return out, false
	}

	n := 0
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return [RecoveryCodeNormalizedLen]byte{}, false
		}
		if n >= RecoveryCodeNormalizedLen {
			return [RecoveryCodeNormalizedLen]byte{}, false
		}
		out[n] = c
		n++
	}

	if n != RecoveryCodeNormalizedLen {
		return [RecoveryCodeNormalizedLen]byte{}, false
	}
	return out, true
}

func hashRecoveryCode(salt [recoveryCodeSaltLen]byte, normalized [RecoveryCodeNormalizedLen]byte) [sha256.Size]byte {
	var buf [recoveryCodeSaltLen + RecoveryCodeNormalizedLen]byte
	copy(buf[:recoveryCodeSaltLen], salt[:])
	copy(buf[recoveryCodeSaltLen:], normalized[:])
	sum := sha256.Sum256(buf[:])
	clear(buf[:])
	return sum
}

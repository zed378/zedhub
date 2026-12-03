package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
)

const (
	// PreAuthVerifierVersionV1 is the ADR-061 credential verifier format version.
	PreAuthVerifierVersionV1 = 1
)

// ComputeLookupTag computes the ADR-061 keyed lookup tag: HMAC-SHA-256(pepper, token).
// Neither the pepper nor the raw token is stored in the database.
func ComputeLookupTag(pepper [32]byte, token []byte) [32]byte {
	mac := hmac.New(sha256.New, pepper[:])
	_, _ = mac.Write(token)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// ComputeSaltedVerifier computes the ADR-061 salted credential verifier: SHA-256(salt || token).
func ComputeSaltedVerifier(salt [32]byte, token []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(salt[:])
	_, _ = h.Write(token)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewPreAuthVerifierMaterial derives a random 32-byte salt, lookup tag, and salted verifier
// for a caller-supplied pre-auth token and external pepper (ADR-061).
func NewPreAuthVerifierMaterial(pepper [32]byte, token []byte) (salt, lookupTag, verifier [32]byte, err error) {
	if len(token) == 0 {
		return salt, lookupTag, verifier, fmt.Errorf("%w: empty pre-auth token", ErrInvalidInput)
	}
	if _, err = rand.Read(salt[:]); err != nil {
		return salt, lookupTag, verifier, fmt.Errorf("generate credential salt: %w", err)
	}
	lookupTag = ComputeLookupTag(pepper, token)
	verifier = ComputeSaltedVerifier(salt, token)
	return salt, lookupTag, verifier, nil
}

// VerifyPreAuthToken verifies a presented token against stored ADR-061 credential metadata
// using constant-time comparison on both the keyed lookup tag and salted verifier.
func VerifyPreAuthToken(
	pepper [32]byte,
	verifierVersion int,
	salt [32]byte,
	storedLookupTag [32]byte,
	storedVerifier [32]byte,
	presentedToken []byte,
) bool {
	if verifierVersion != PreAuthVerifierVersionV1 || len(presentedToken) == 0 {
		return false
	}
	computedTag := ComputeLookupTag(pepper, presentedToken)
	computedVerifier := ComputeSaltedVerifier(salt, presentedToken)
	tagOK := subtle.ConstantTimeCompare(computedTag[:], storedLookupTag[:]) == 1
	verifierOK := subtle.ConstantTimeCompare(computedVerifier[:], storedVerifier[:]) == 1
	return tagOK && verifierOK
}

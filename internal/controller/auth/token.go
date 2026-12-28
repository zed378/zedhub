package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const (
	tokenSize = 32
	// EncodedTokenLen is the length of a token in a cookie or a header.
	EncodedTokenLen = 43

	csrfLabel = "zedhub csrf v1"
)

var errBadToken = errors.New("token is not valid")

// Token is a random bearer secret. Two pointer levels keep it out of fmt and
// reflection output (AB-21).
type Token struct {
	value **[tokenSize]byte
}

func newToken() (Token, error) {
	b := new([tokenSize]byte)
	if _, err := rand.Read(b[:]); err != nil {
		return Token{}, fmt.Errorf("generate token: %w", err)
	}
	return Token{value: &b}, nil
}

// ParseToken accepts exactly the form that Encode returns.
func ParseToken(s string) (Token, error) {
	if len(s) != EncodedTokenLen {
		return Token{}, errBadToken
	}
	b := new([tokenSize]byte)
	if n, err := base64.RawURLEncoding.Strict().Decode(b[:], []byte(s)); err != nil || n != tokenSize {
		return Token{}, errBadToken
	}
	return Token{value: &b}, nil
}

// IsZero reports whether t holds no secret.
func (t Token) IsZero() bool { return t.value == nil }

// Encode returns the secret for the cookie. Call it nowhere else.
func (t Token) Encode() string {
	if t.IsZero() {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString((*t.value)[:])
}

func (t Token) Hash() [sha256.Size]byte { return sha256.Sum256((*t.value)[:]) }

// CSRF derives the token that a page must send with a change. A page can read
// it only from a response of the same origin, and it does not reveal t (ADR-196).
func (t Token) CSRF() string {
	mac := hmac.New(sha256.New, (*t.value)[:])
	_, _ = mac.Write([]byte(csrfLabel))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CheckCSRF compares in constant time.
func (t Token) CheckCSRF(got string) bool {
	return !t.IsZero() && hmac.Equal([]byte(got), []byte(t.CSRF()))
}

func (Token) String() string   { return "[REDACTED]" }
func (Token) GoString() string { return "[REDACTED]" }

// Format redacts the token for every verb (AB-21).
func (Token) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, "[REDACTED]") }

// LogValue redacts the token in slog (AB-21).
func (Token) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

const (
	// apiTokenPrefix lets people and secret scanners recognize a token.
	apiTokenPrefix = "zhat_"
	// EncodedAPITokenLen is the length of an API token in a header.
	EncodedAPITokenLen = len(apiTokenPrefix) + EncodedTokenLen

	apiTokenLabel = "zedhub api token v1\x00" // #nosec G101 -- a public label
)

// NewAPIToken makes the secret of an API token.
func NewAPIToken() (Token, error) { return newToken() }

// ParseAPIToken accepts exactly the form that EncodeAPI returns.
func ParseAPIToken(s string) (Token, error) {
	if len(s) != EncodedAPITokenLen || s[:len(apiTokenPrefix)] != apiTokenPrefix {
		return Token{}, errBadToken
	}
	return ParseToken(s[len(apiTokenPrefix):])
}

// EncodeAPI returns the secret for the one response that shows it.
func (t Token) EncodeAPI() string { return apiTokenPrefix + t.Encode() }

// APIHash is what the database holds. The label keeps it apart from Hash, so a
// session token can never pass as an API token, or the other way around.
func (t Token) APIHash() [sha256.Size]byte {
	return sha256.Sum256(append([]byte(apiTokenLabel), (*t.value)[:]...))
}

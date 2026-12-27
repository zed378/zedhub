// Package totp implements RFC 6238 TOTP codes, one-time recovery codes, and
// authenticated sealing of TOTP secrets at rest (ADR-137, ADR-195, ADR-196).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP specifies HMAC-SHA-1 for authenticator compatibility.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"time"
)

const (
	// SecretSize is the byte length of a TOTP secret (160 bits, initial value).
	SecretSize = 20
	// Digits is the number of decimal digits in a TOTP code (initial value).
	Digits = 6
	// PeriodSeconds is the TOTP time-step duration in seconds (initial value).
	PeriodSeconds = int64(30)
	// Issuer identifies Zedhub in otpauth URIs.
	Issuer = "Zedhub"
	// Algorithm names the HMAC hash in otpauth URIs.
	Algorithm = "SHA1"

	// stepSkew accepts one step before and one step after the current step (initial value).
	stepSkew = int64(1)
	// otpModulo truncates the RFC 4226 dynamic binary code to Digits decimal digits.
	otpModulo = uint32(1_000_000)

	asciiDigits = "0123456789"
)

var unpaddedBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Secret holds a TOTP secret behind two pointer levels so fmt and reflection
// cannot expose the secret bytes even inside an unexported field (AB-21).
type Secret struct {
	value **[SecretSize]byte
}

func fromBytes(b [SecretSize]byte) Secret {
	copied := new([SecretSize]byte)
	*copied = b
	return Secret{value: &copied}
}

func (s Secret) bytes() ([SecretSize]byte, bool) {
	if s.value == nil || *s.value == nil {
		return [SecretSize]byte{}, false
	}
	return **s.value, true
}

// NewSecret generates a random SecretSize-byte TOTP secret using crypto/rand.
func NewSecret() (Secret, error) {
	var raw [SecretSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Secret{}, fmt.Errorf("generate totp secret: %w", err)
	}
	secret := fromBytes(raw)
	clear(raw[:])
	return secret, nil
}

// Base32 returns the secret encoded as unpadded RFC 4648 base32, or an empty
// string if s is uninitialised.
func (s Secret) Base32() string {
	raw, ok := s.bytes()
	if !ok {
		return ""
	}
	encoded := unpaddedBase32.EncodeToString(raw[:])
	clear(raw[:])
	return encoded
}

// URI returns the otpauth URI for username with path and query escaping.
// It returns an empty string if s is uninitialised.
func (s Secret) URI(username string) string {
	b32 := s.Base32()
	if b32 == "" {
		return ""
	}
	return "otpauth://totp/" + url.PathEscape(Issuer+":"+username) +
		"?secret=" + url.QueryEscape(b32) +
		"&issuer=" + url.QueryEscape(Issuer) +
		"&algorithm=" + url.QueryEscape(Algorithm) +
		"&digits=" + strconv.Itoa(Digits) +
		"&period=" + strconv.FormatInt(PeriodSeconds, 10)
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

// Match checks code against the time steps now-1, now, and now+1 using
// constant-time comparison and always evaluating all three steps. When more
// than one step matches, it returns the newest step. Times before 1970,
// uninitialised secrets, and codes that are not exactly 6 ASCII digits never match.
func Match(secret Secret, code string, now time.Time) (int64, bool) {
	raw, ok := secret.bytes()
	if !ok {
		return 0, false
	}
	defer clear(raw[:])

	unix := now.Unix()
	if unix < 0 {
		return 0, false
	}
	if len(code) != Digits {
		return 0, false
	}
	var codeBytes [Digits]byte
	for i := 0; i < Digits; i++ {
		c := code[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		codeBytes[i] = c
	}

	currentStep := unix / PeriodSeconds
	var matchedStep int64
	matched := 0

	// Iterate oldest to newest so a later match replaces an earlier one.
	for _, offset := range [...]int64{-stepSkew, 0, stepSkew} {
		valid := true
		var step int64
		switch {
		case offset < 0 && currentStep < -offset:
			valid = false
		case offset > 0 && currentStep > math.MaxInt64-offset:
			valid = false
		default:
			step = currentStep + offset
		}

		// Always run HMAC-SHA-1 and constant-time compare to avoid timing leaks on boundary steps.
		var evalStep uint64
		if valid && step >= 0 {
			evalStep = uint64(step)
		}
		expected := codeAtStep(raw, evalStep)
		match := subtle.ConstantTimeCompare(expected[:], codeBytes[:])
		if !valid {
			match = 0
		}

		// Constant-time select for int64 works identically on 32-bit and 64-bit targets.
		mask := -int64(match)
		matchedStep = (step & mask) | (matchedStep &^ mask)
		matched |= match
	}

	return matchedStep, matched == 1
}

// codeAtStep computes the RFC 6238 HMAC-SHA-1 dynamic truncated code for step.
func codeAtStep(secret [SecretSize]byte, step uint64) [Digits]byte {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], step)

	mac := hmac.New(sha1.New, secret[:])
	_, _ = mac.Write(counter[:])
	var sum [sha1.Size]byte
	mac.Sum(sum[:0])

	offset := sum[len(sum)-1] & 0x0f
	binaryCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	val := binaryCode % otpModulo

	var out [Digits]byte
	for i := Digits - 1; i >= 0; i-- {
		out[i] = asciiDigits[val%10]
		val /= 10
	}
	return out
}

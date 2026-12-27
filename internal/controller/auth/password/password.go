// Package password verifies local account passwords under the ADR-195 work limits.
package password

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Initial values from ADR-137, ADR-195 and P3-01.
const (
	memoryKiB   = 65536
	passes      = 3
	lanes       = 1
	saltBytes   = 16
	hashBytes   = 32
	minBytes    = 12
	maxBytes    = 128
	maxPHCBytes = 512
	maxActive   = 2
	maxWaiting  = 8
	maxWait     = 2 * time.Second
)

var (
	ErrBusy          = errors.New("password verification capacity exhausted")
	ErrPolicy        = errors.New("password does not meet policy")
	ErrMalformedHash = errors.New("invalid stored password verifier")

	phcPrefix = fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$", argon2.Version, memoryKiB, passes, lanes)
	phcBase64 = base64.RawStdEncoding.Strict()
)

// Hasher shares one work budget across all accounts, including unknown ones.
type Hasher struct {
	slots    chan struct{}
	waiting  chan struct{}
	evaluate func(password, salt []byte) []byte
	dummy    *string // Keep nested formatting from walking the verifier (AB-21).
}

func (Hasher) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[REDACTED]")
}

func (Hasher) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// New prepares a random verifier so unknown accounts pay the same cost (AB-25).
func New() (*Hasher, error) {
	h := newHasher()
	var random [hashBytes]byte
	defer clear(random[:])
	if _, err := rand.Read(random[:]); err != nil {
		return nil, errors.New("could not initialize password verifier")
	}
	dummy, err := h.hash(context.Background(), random[:])
	if err != nil {
		return nil, err
	}
	h.dummy = &dummy
	return h, nil
}

func newHasher() *Hasher {
	return &Hasher{
		slots:   make(chan struct{}, maxActive),
		waiting: make(chan struct{}, maxWaiting),
		evaluate: func(password, salt []byte) []byte {
			return argon2.IDKey(password, salt, passes, memoryKiB, lanes, hashBytes)
		},
	}
}

// CheckPolicy checks the UTF-8 byte length without normalizing the password.
func CheckPolicy(password []byte) error {
	if len(password) < minBytes || len(password) > maxBytes || !utf8.Valid(password) || bytes.IndexFunc(password, unicode.IsControl) >= 0 {
		return ErrPolicy
	}
	return nil
}

// Hash returns a salted PHC string for storage only. The caller owns password.
func (h *Hasher) Hash(ctx context.Context, password []byte) (string, error) {
	if err := CheckPolicy(password); err != nil {
		return "", err
	}
	return h.hash(ctx, password)
}

func (h *Hasher) hash(ctx context.Context, password []byte) (string, error) {
	var salt [saltBytes]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", errors.New("could not generate password salt")
	}
	hash, err := h.derive(ctx, password, salt[:])
	if err != nil {
		return "", err
	}
	defer clear(hash)
	return phcPrefix + phcBase64.EncodeToString(salt[:]) + "$" + phcBase64.EncodeToString(hash), nil
}

// Verify returns a clean mismatch for oversized input before parsing or queuing.
func (h *Hasher) Verify(ctx context.Context, password []byte, phc string) (bool, error) {
	if len(password) > maxBytes {
		return false, nil
	}
	salt, want, err := parsePHC(phc)
	if err != nil {
		return false, err
	}
	defer clear(want)
	got, err := h.derive(ctx, password, salt)
	if err != nil {
		return false, err
	}
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// VerifyUnknown discards the match. A nil error only means the check completed.
func (h *Hasher) VerifyUnknown(ctx context.Context, password []byte) error {
	if h.dummy == nil {
		return ErrMalformedHash
	}
	_, err := h.Verify(ctx, password, *h.dummy)
	return err
}

func parsePHC(phc string) (salt, hash []byte, err error) {
	// Database values must never control the Argon2 allocation (AB-25).
	if len(phc) > maxPHCBytes || !strings.HasPrefix(phc, phcPrefix) {
		return nil, nil, ErrMalformedHash
	}
	s, v, ok := strings.Cut(phc[len(phcPrefix):], "$")
	if !ok || len(s) != phcBase64.EncodedLen(saltBytes) || len(v) != phcBase64.EncodedLen(hashBytes) {
		return nil, nil, ErrMalformedHash
	}
	// Strict decoding checks unused bits but still skips CR and LF.
	salt, err = phcBase64.DecodeString(s)
	if err != nil || len(salt) != saltBytes {
		return nil, nil, ErrMalformedHash
	}
	hash, err = phcBase64.DecodeString(v)
	if err != nil || len(hash) != hashBytes {
		return nil, nil, ErrMalformedHash
	}
	return salt, hash, nil
}

func (h *Hasher) derive(ctx context.Context, password, salt []byte) ([]byte, error) {
	if err := h.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-h.slots }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Argon2 cannot be interrupted. Keep the slot until it actually returns.
	p := bytes.Clone(password)
	defer clear(p)
	hash := h.evaluate(p, salt)
	if err := ctx.Err(); err != nil {
		clear(hash)
		return nil, err
	}
	return hash, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case h.slots <- struct{}{}:
		return nil
	default:
	}
	select {
	case h.waiting <- struct{}{}:
		defer func() { <-h.waiting }()
	default:
		return ErrBusy
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrBusy
	}
}
